"""Lab console. Each scenario runs once against the vulnerable lab."""

from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.responses import HTMLResponse, JSONResponse

_FORM = "application/x-www-form-urlencoded"
_PAGE = Path(__file__).with_name("console.html")

SCENARIOS = (
    {
        "id": "parser-empty-login",
        "title": "Missing password",
        "summary": (
            "POST /login with username=empty-secret and no password field. "
            "An empty password= is a different request."
        ),
        "steps": (
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=empty-secret",
            },
        ),
    },
    {
        "id": "parser-type-mismatch",
        "title": "Content-Type mismatch",
        "summary": (
            "Form header with a JSON body on POST /reset-password. "
            "A matching form or JSON request issues a reset token in both modes."
        ),
        "steps": (
            {
                "method": "POST",
                "path": "/reset-password",
                "headers": {"content-type": _FORM},
                "body": '{"username":"alice","new_password":"NewPassword123"}',
            },
        ),
    },
    {
        "id": "login-enumeration",
        "title": "Username enumeration",
        "summary": (
            "Failed logins for ghost, alice, pinkarmor.none, and pinkarmor, "
            "all with wrong-password."
        ),
        "steps": (
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=ghost&password=wrong-password",
            },
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=wrong-password",
            },
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=pinkarmor.none&password=wrong-password",
            },
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=pinkarmor&password=wrong-password",
            },
        ),
    },
    {
        "id": "session-fixation",
        "title": "Session fixation",
        "summary": (
            "Alice logs in while already sending session=preauth-session, "
            "then /account is opened with that old cookie and with the new cookie."
        ),
        "steps": (
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=Password123",
                "cookie": "session=preauth-session",
                "save_cookie": True,
            },
            {
                "method": "GET",
                "path": "/account",
                "cookie": "session=preauth-session",
            },
            {"method": "GET", "path": "/account", "cookie": "saved"},
        ),
    },
    {
        "id": "session-cookie-flags",
        "title": "Cookie flags",
        "summary": "Set-Cookie after Alice logs in with the correct password.",
        "steps": (
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=Password123",
            },
        ),
    },
    {
        "id": "logout-keeps-session",
        "title": "Logout replay",
        "summary": "Log in, log out, then GET /account with the original cookie.",
        "steps": (
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=Password123",
                "save_cookie": True,
            },
            {"method": "POST", "path": "/logout", "cookie": "saved"},
            {"method": "GET", "path": "/account", "cookie": "saved"},
        ),
    },
    {
        "id": "workflow-skip",
        "title": "Reset without token",
        "summary": "POST /reset-password/complete with a new password and no token.",
        "steps": (
            {
                "method": "POST",
                "path": "/reset-password/complete",
                "headers": {"content-type": _FORM},
                "body": "username=alice&new_password=NewPassword123",
            },
        ),
        "show_password": True,
    },
    {
        "id": "method-gate",
        "title": "Method gate",
        "summary": (
            "GET /admin and POST /admin with no session. "
            "Alice is the admin account when a session is present."
        ),
        "steps": (
            {"method": "GET", "path": "/admin"},
            {"method": "POST", "path": "/admin"},
        ),
    },
    {
        "id": "login-rate-limit",
        "title": "Login rate limit",
        "summary": (
            "Before limit the failures are 401. At the limit the correct password "
            "is 429. After the cooldown the correct password can be tried again. "
            "The console moves the lab clock. The request does not."
        ),
        "steps": (
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=wrong-password",
                "clock": 1000,
            },
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=wrong-password",
                "clock": 1000,
            },
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=wrong-password",
                "clock": 1000,
            },
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=Password123",
                "clock": 1000,
            },
            {
                "method": "POST",
                "path": "/login",
                "headers": {"content-type": _FORM},
                "body": "username=alice&password=Password123",
                "clock": 1060,
            },
        ),
    },
    {
        "id": "identity-header",
        "title": "Identity header",
        "summary": (
            "GET /admin with X-Authenticated-User: alice and no session. "
            "Secure trusts the session. Vulnerable trusts that client header "
            "without a gateway check."
        ),
        "steps": (
            {
                "method": "GET",
                "path": "/admin",
                "headers": {"x-authenticated-user": "alice"},
            },
        ),
    },
)
_BY_ID = {item["id"]: item for item in SCENARIOS}
_DETAIL = {
    "parser-empty-login": (
        "missing_field",
        "Reject a missing password before compare",
        "Accept a missing password when the stored secret is empty",
        ["status", "response body", "Set-Cookie"],
    ),
    "parser-type-mismatch": (
        "body_parser_differential",
        "Reject a form header with a JSON body",
        "Issue a reset token after the backend reads the JSON",
        ["status", "response body"],
    ),
    "login-enumeration": (
        "username_enumeration",
        "Use one failure sentence",
        "Name whether the username exists",
        ["status", "response body"],
    ),
    "session-fixation": (
        "session_fixation",
        "Drop the old session id and accept only the new one",
        "Keep the supplied session id",
        ["status", "Set-Cookie"],
    ),
    "session-cookie-flags": (
        "cookie_flags",
        "Set Secure, HttpOnly, and SameSite",
        "Set the session id without those flags",
        ["Set-Cookie"],
    ),
    "logout-keeps-session": (
        "session_invalidation",
        "The logged-out cookie receives 401",
        "Logout returns 200 and the old cookie still reaches the account",
        ["status", "response body"],
    ),
    "workflow-skip": (
        "authentication_workflow",
        "Reject a reset that has no token",
        "Change the password with no token",
        ["status", "response body"],
    ),
    "method-gate": (
        "method_gate",
        "Require an admin session for GET and POST",
        "Leave POST /admin open without a session",
        ["status", "response body"],
    ),
    "login-rate-limit": (
        "account_lockout_cooldown",
        "401 before the limit, 429 at the limit, then allow a retry after cooldown",
        "Do not count failures",
        ["status", "response body"],
    ),
    "identity-header": (
        "trusted_identity_boundary",
        "Ignore a client identity header and require a session",
        "Trust X-Authenticated-User from the client",
        ["status", "response body"],
    ),
}


def page() -> HTMLResponse:
    return HTMLResponse(_PAGE.read_text(encoding="utf-8"))


def meta() -> dict:
    return {
        "scenarios": [
            {"id": item["id"], "title": item["title"], "summary": item["summary"]}
            for item in SCENARIOS
        ],
    }


async def run_scenario(scenario_id: str) -> JSONResponse | dict:
    scenario = _BY_ID.get(scenario_id)
    if scenario is None:
        return JSONResponse({"error": "unknown scenario"}, status_code=404)
    from labs.authentication.service import create_app

    mechanism, _baseline, expectation, compared = _DETAIL[scenario_id]
    return {
        "scenario_id": scenario_id,
        "title": scenario["title"],
        "summary": scenario["summary"],
        "mechanism": mechanism,
        "expectation": expectation,
        "what_to_observe": compared,
        "result": await _play(create_app(), scenario),
    }


async def _play(app, scenario: dict) -> dict:
    saved = ""
    steps = []
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://lab.local"
    ) as client:
        for step in scenario["steps"]:
            if "clock" in step:
                moment = float(step["clock"])
                app.state.now = lambda moment=moment: moment
            headers = dict(step.get("headers") or {})
            headers.pop("x-lab-now", None)
            cookie = step.get("cookie")
            if cookie == "saved" and saved:
                headers["cookie"] = saved
            elif isinstance(cookie, str) and cookie != "saved":
                headers["cookie"] = cookie
            response = await client.request(
                step["method"],
                step["path"],
                headers=headers,
                content=step.get("body"),
            )
            set_cookie = response.headers.get("set-cookie", "")
            if step.get("save_cookie") and set_cookie:
                saved = set_cookie.split(";", 1)[0]
            shown = {}
            if set_cookie:
                shown["set-cookie"] = set_cookie
            steps.append(
                {
                    "method": step["method"],
                    "path": step["path"],
                    "request_headers": headers,
                    "request_body": step.get("body", ""),
                    "status": response.status_code,
                    "response_headers": shown,
                    "response_body": response.text,
                }
            )
    result = {"steps": steps}
    if scenario.get("show_password"):
        result["alice_password"] = app.state.lab.passwords["alice"]
    return result

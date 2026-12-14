"""Loopback-only vulnerable/patched command-injection lab for the active checker.

Run only as a local development lab, for example:
    python -m uvicorn labs.command_injection:app --host 127.0.0.1 --port 9003

The vulnerable routes intentionally pass input to a shell. Never expose this app
outside loopback or use it with real data.
"""

import json
import subprocess
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

app = FastAPI(title="Infinite Monkey Command Injection Lab")
SESSION_COOKIE = "ci_lab=authorized"


def _authorized(request: Request) -> bool:
    return request.headers.get("cookie", "") == SESSION_COOKIE


def _run_vulnerable(value: str) -> str:
    # Deliberately unsafe for a local training target. This is not production code.
    completed = subprocess.run(
        "printf '%s' " + value,
        shell=True,
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    )
    return completed.stdout


def _run_patched(value: str) -> str:
    completed = subprocess.run(
        ["printf", "%s", value],
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    )
    return completed.stdout


def _run_blind(value: str, vulnerable: bool) -> None:
    if vulnerable:
        command = "printf '%s' " + value
        subprocess.run(
            command,
            shell=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
    else:
        subprocess.run(
            ["printf", "%s", value],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )


def _blind_response(request: Request, value: str, vulnerable: bool):
    if not _authorized(request):
        return PlainTextResponse("session required", status_code=401)
    try:
        _run_blind(value, vulnerable)
    except subprocess.TimeoutExpired:
        return PlainTextResponse("lab command timed out", status_code=504)
    return PlainTextResponse("completed")


def _response(request: Request, value: str, vulnerable: bool):
    if not _authorized(request):
        return PlainTextResponse("session required", status_code=401)
    try:
        result = _run_vulnerable(value) if vulnerable else _run_patched(value)
    except subprocess.TimeoutExpired:
        return PlainTextResponse("lab command timed out", status_code=504)
    return PlainTextResponse(result)


@app.get("/vulnerable/query")
async def vulnerable_query(request: Request, storeId: str = ""):
    return _response(request, storeId, True)


@app.get("/patched/query")
async def patched_query(request: Request, storeId: str = ""):
    return _response(request, storeId, False)


@app.get("/vulnerable/blind/query")
async def vulnerable_blind_query(request: Request, storeId: str = ""):
    return _blind_response(request, storeId, True)


@app.get("/patched/blind/query")
async def patched_blind_query(request: Request, storeId: str = ""):
    return _blind_response(request, storeId, False)


async def _form_value(request: Request) -> str:
    raw = (await request.body()).decode("utf-8", errors="replace")
    return parse_qs(raw, keep_blank_values=True).get("storeId", [""])[0]


@app.post("/vulnerable/form")
async def vulnerable_form(request: Request):
    return _response(request, await _form_value(request), True)


@app.post("/patched/form")
async def patched_form(request: Request):
    return _response(request, await _form_value(request), False)


@app.post("/vulnerable/blind/form")
async def vulnerable_blind_form(request: Request):
    return _blind_response(request, await _form_value(request), True)


@app.post("/patched/blind/form")
async def patched_blind_form(request: Request):
    return _blind_response(request, await _form_value(request), False)


async def _json_value(request: Request) -> str:
    try:
        body = json.loads((await request.body()).decode("utf-8"))
    except (ValueError, UnicodeError):
        return ""
    value = body.get("storeId", "") if isinstance(body, dict) else ""
    return value if isinstance(value, str) else str(value)


@app.post("/vulnerable/json")
async def vulnerable_json(request: Request):
    return _response(request, await _json_value(request), True)


@app.post("/patched/json")
async def patched_json(request: Request):
    return _response(request, await _json_value(request), False)


@app.post("/vulnerable/blind/json")
async def vulnerable_blind_json(request: Request):
    return _blind_response(request, await _json_value(request), True)


@app.post("/patched/blind/json")
async def patched_blind_json(request: Request):
    return _blind_response(request, await _json_value(request), False)

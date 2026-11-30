"""Second loopback lab for endpoint holdout evaluation.

Run with:
    python -m uvicorn labs.command_injection_holdout:app --host 127.0.0.1 --port 9004

This app intentionally uses different field names and an `echo` shell sink from
the development lab. Keep it bound to loopback; the vulnerable routes are unsafe.
"""

import json
import subprocess
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

app = FastAPI(title="Infinite Monkey Command Injection Holdout Lab")
SESSION_COOKIE = "ci_holdout=authorized"


def _authorized(request: Request) -> bool:
    return request.headers.get("cookie", "") == SESSION_COOKIE


def _execute(value: str, vulnerable: bool, blind: bool = False) -> str:
    if vulnerable:
        completed = subprocess.run(
            "echo " + value,
            shell=True,
            stdout=subprocess.DEVNULL if blind else subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
            check=False,
        )
    else:
        completed = subprocess.run(
            ["echo", value],
            stdout=subprocess.DEVNULL if blind else subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
            check=False,
        )
    return "" if blind else completed.stdout


def _response(request: Request, value: str, vulnerable: bool, blind: bool = False):
    if not _authorized(request):
        return PlainTextResponse("session required", status_code=401)
    try:
        result = _execute(value, vulnerable, blind)
    except subprocess.TimeoutExpired:
        return PlainTextResponse("holdout command timed out", status_code=504)
    return PlainTextResponse("completed" if blind else result)


@app.get("/vulnerable/query")
async def vulnerable_query(request: Request, ref: str = ""):
    return _response(request, ref, True)


@app.get("/patched/query")
async def patched_query(request: Request, ref: str = ""):
    return _response(request, ref, False)


@app.get("/vulnerable/blind/query")
async def vulnerable_blind_query(request: Request, ref: str = ""):
    return _response(request, ref, True, blind=True)


@app.get("/patched/blind/query")
async def patched_blind_query(request: Request, ref: str = ""):
    return _response(request, ref, False, blind=True)


async def _form_value(request: Request) -> str:
    raw = (await request.body()).decode("utf-8", errors="replace")
    return parse_qs(raw, keep_blank_values=True).get("assetTag", [""])[0]


@app.post("/vulnerable/form")
async def vulnerable_form(request: Request):
    return _response(request, await _form_value(request), True)


@app.post("/patched/form")
async def patched_form(request: Request):
    return _response(request, await _form_value(request), False)


@app.post("/vulnerable/blind/form")
async def vulnerable_blind_form(request: Request):
    return _response(request, await _form_value(request), True, blind=True)


@app.post("/patched/blind/form")
async def patched_blind_form(request: Request):
    return _response(request, await _form_value(request), False, blind=True)


async def _json_value(request: Request) -> str:
    try:
        body = json.loads((await request.body()).decode("utf-8"))
    except (ValueError, UnicodeError):
        return ""
    value = body.get("itemCode", "") if isinstance(body, dict) else ""
    return value if isinstance(value, str) else str(value)


@app.post("/vulnerable/json")
async def vulnerable_json(request: Request):
    return _response(request, await _json_value(request), True)


@app.post("/patched/json")
async def patched_json(request: Request):
    return _response(request, await _json_value(request), False)


@app.post("/vulnerable/blind/json")
async def vulnerable_blind_json(request: Request):
    return _response(request, await _json_value(request), True, blind=True)


@app.post("/patched/blind/json")
async def patched_blind_json(request: Request):
    return _response(request, await _json_value(request), False, blind=True)

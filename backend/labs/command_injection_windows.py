"""Windows cmd.exe command-injection lab for WSL loopback evaluation.

Run with:
    python -m uvicorn labs.command_injection_windows:app --host 127.0.0.1 --port 9005

The vulnerable routes intentionally pass input to cmd.exe. Keep this training
app on loopback and use only its fixed, non-sensitive inputs.
"""

import json
import subprocess
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

app = FastAPI(title="Infinite Monkey Windows Command Injection Lab")
SESSION_COOKIE = "ci_windows=authorized"
WINDOWS_CWD = Path("/mnt/c/Windows") if Path("/mnt/c/Windows").is_dir() else None


def _authorized(request: Request) -> bool:
    return request.headers.get("cookie", "") == SESSION_COOKIE


def _run_vulnerable(value: str, *, blind: bool) -> str:
    return (
        subprocess.run(
            ["cmd.exe", "/d", "/c", "echo " + value],
            cwd=WINDOWS_CWD,
            stdout=subprocess.DEVNULL if blind else subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        ).stdout
        or ""
    )


def _response(request: Request, value: str, *, vulnerable: bool, blind: bool = False):
    if not _authorized(request):
        return PlainTextResponse("session required", status_code=401)
    if not vulnerable:
        return PlainTextResponse("completed" if blind else value)
    try:
        output = _run_vulnerable(value, blind=blind)
    except (OSError, subprocess.TimeoutExpired):
        return PlainTextResponse("Windows command lab failed", status_code=504)
    return PlainTextResponse("completed" if blind else output)


@app.get("/vulnerable/query")
async def vulnerable_query(request: Request, ref: str = ""):
    return _response(request, ref, vulnerable=True)


@app.get("/patched/query")
async def patched_query(request: Request, ref: str = ""):
    return _response(request, ref, vulnerable=False)


@app.get("/vulnerable/blind/query")
async def vulnerable_blind_query(request: Request, ref: str = ""):
    return _response(request, ref, vulnerable=True, blind=True)


@app.get("/patched/blind/query")
async def patched_blind_query(request: Request, ref: str = ""):
    return _response(request, ref, vulnerable=False, blind=True)


async def _form_value(request: Request) -> str:
    raw = (await request.body()).decode("utf-8", errors="replace")
    return parse_qs(raw, keep_blank_values=True).get("assetTag", [""])[0]


@app.post("/vulnerable/form")
async def vulnerable_form(request: Request):
    return _response(request, await _form_value(request), vulnerable=True)


@app.post("/patched/form")
async def patched_form(request: Request):
    return _response(request, await _form_value(request), vulnerable=False)


@app.post("/vulnerable/blind/form")
async def vulnerable_blind_form(request: Request):
    return _response(request, await _form_value(request), vulnerable=True, blind=True)


@app.post("/patched/blind/form")
async def patched_blind_form(request: Request):
    return _response(request, await _form_value(request), vulnerable=False, blind=True)


async def _json_value(request: Request) -> str:
    try:
        body = json.loads((await request.body()).decode("utf-8"))
    except (ValueError, UnicodeError):
        return ""
    value = body.get("itemCode", "") if isinstance(body, dict) else ""
    return value if isinstance(value, str) else str(value)


@app.post("/vulnerable/json")
async def vulnerable_json(request: Request):
    return _response(request, await _json_value(request), vulnerable=True)


@app.post("/patched/json")
async def patched_json(request: Request):
    return _response(request, await _json_value(request), vulnerable=False)


@app.post("/vulnerable/blind/json")
async def vulnerable_blind_json(request: Request):
    return _response(request, await _json_value(request), vulnerable=True, blind=True)


@app.post("/patched/blind/json")
async def patched_blind_json(request: Request):
    return _response(request, await _json_value(request), vulnerable=False, blind=True)

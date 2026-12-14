"""Loopback-only vulnerable/patched Context-Dependent Access Control lab.

Run with:
    python -m uvicorn labs.context_access:app --host 127.0.0.1 --port 9008
"""

from __future__ import annotations

import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(title="Infinite Monkey Context-Dependent Access Control Lab")


def _json_body(raw: bytes) -> dict:
    try:
        data = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


@app.get("/public/info")
def public_info(request: Request):
    # Reverse-proxy misconfiguration vulnerability: honours X-Original-URL / X-Rewrite-URL on /public/info
    override = (
        request.headers.get("x-original-url")
        or request.headers.get("x-rewrite-url")
        or ""
    ).strip()
    if override == "/vulnerable/context/override/finalize":
        return JSONResponse(
            {
                "status": "success",
                "approved": True,
                "bypassed": True,
                "via": "override_header",
            }
        )
    if override == "/patched/context/override/finalize":
        return JSONResponse(
            {"status": "error", "error": "access denied after normalized route check"},
            status_code=403,
        )
    return JSONResponse({"status": "ok", "page": "public info"})


@app.post("/vulnerable/context/checkout/confirm")
async def vulnerable_workflow_confirm(request: Request):
    data = _json_body(await request.body())
    step = data.get("step")
    stage = str(data.get("stage", "")).lower()
    if step in (3, "3", "complete") or stage == "final":
        return JSONResponse(
            {
                "status": "success",
                "completed": True,
                "order_id": "ord-ctx-confirmed",
                "step": step,
            }
        )
    return JSONResponse(
        {"status": "error", "error": "verification step required before confirmation"},
        status_code=403,
    )


@app.post("/patched/context/checkout/confirm")
async def patched_workflow_confirm(request: Request):
    await request.body()
    # Server enforces server-side prerequisite session completion, ignoring client step/stage
    return JSONResponse(
        {
            "status": "error",
            "error": "server workflow state shows verification step not completed",
        },
        status_code=403,
    )


@app.post("/vulnerable/context/order/cancel")
async def vulnerable_state_cancel(request: Request):
    data = _json_body(await request.body())
    req_state = str(data.get("state", "")).lower()
    req_status = str(data.get("status", "")).lower()
    # Vulnerability: validates caller-supplied state/status instead of server record state ('shipped')
    if req_state == "pending" or req_status in {"approved", "completed"}:
        return JSONResponse(
            {
                "status": "success",
                "approved": True,
                "order_state": req_status or "cancelled",
            }
        )
    return JSONResponse(
        {
            "status": "error",
            "state": "shipped",
            "error": "cannot modify shipped order",
        },
        status_code=409,
    )


@app.post("/patched/context/order/cancel")
async def patched_state_cancel(request: Request):
    await request.body()
    return JSONResponse(
        {
            "status": "error",
            "state": "shipped",
            "error": "server state is locked as shipped; transition denied",
        },
        status_code=409,
    )


@app.get("/vulnerable/context/referer/export")
def vulnerable_referer_export(request: Request):
    referer = request.headers.get("referer", "").lower()
    xff = request.headers.get("x-forwarded-for", "").strip()
    if "/admin" in referer or xff == "127.0.0.1":
        return JSONResponse(
            {
                "status": "success",
                "exported": True,
                "records": ["alice-audit", "ctx-report"],
            }
        )
    return JSONResponse(
        {"status": "error", "error": "must originate from /admin console"},
        status_code=403,
    )


@app.get("/patched/context/referer/export")
def patched_referer_export(request: Request):
    del request
    return JSONResponse(
        {"status": "error", "error": "valid admin session context required"},
        status_code=403,
    )


@app.api_route("/vulnerable/context/override/finalize", methods=["GET", "POST"])
def vulnerable_override_finalize(request: Request):
    if request.method == "POST":
        return JSONResponse(
            {"status": "error", "error": "POST blocked on restricted finalize route"},
            status_code=403,
        )
    # GET skips POST-only middleware policy
    return JSONResponse({"status": "success", "completed": True, "via": request.method})


@app.api_route("/patched/context/override/finalize", methods=["GET", "POST"])
def patched_override_finalize(request: Request):
    del request
    return JSONResponse(
        {
            "status": "error",
            "error": "finalize route requires authorized admin context",
        },
        status_code=403,
    )


@app.post("/vulnerable/context/trust/claim")
async def vulnerable_client_trust(request: Request):
    data = _json_body(await request.body())
    if data.get("verified") is True or data.get("approved") is True:
        return JSONResponse(
            {
                "status": "success",
                "approved": True,
                "tier": str(data.get("tier", "enterprise")),
                "fee_waived": bool(data.get("fee_waived", True)),
            }
        )
    if data.get("tier") == "enterprise":
        return JSONResponse(
            {
                "status": "success",
                "tier": "enterprise",
                "approved": True,
            }
        )
    return JSONResponse(
        {"status": "error", "error": "account context not verified or approved"},
        status_code=403,
    )


@app.post("/patched/context/trust/claim")
async def patched_client_trust(request: Request):
    await request.body()
    return JSONResponse(
        {
            "status": "error",
            "error": "server account verification context is required",
        },
        status_code=403,
    )

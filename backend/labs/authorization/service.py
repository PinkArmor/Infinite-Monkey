"""Horizontal IDOR lab. One vulnerable process on 127.0.0.1:9020."""

from __future__ import annotations

import json
from html import escape
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

_ACTOR = {
    "username": "alice",
    "full_name": "Alice Nguyen",
    "email": "alice.nguyen@lab.local",
    "phone": "+84 90 100 1337",
    "cookie": "session=alice-lab",
}
_OBJECTS = {
    "orders": {
        "1337": {
            "id": "1337",
            "owner": "alice",
            "marker": "alice-order",
            "customer": "Alice Nguyen",
            "email": "alice.nguyen@lab.local",
            "phone": "+84 90 100 1337",
            "ship_to": "12 Lab Street, District 1, Ho Chi Minh City",
            "item": "Workshop notebook",
            "total_vnd": 450000,
        },
        "1338": {
            "id": "1338",
            "owner": "bob",
            "marker": "bob-order",
            "customer": "Bob Tran",
            "email": "bob.tran@lab.local",
            "phone": "+84 91 200 1338",
            "ship_to": "88 Sample Road, Cau Giay, Hanoi",
            "item": "Private headset",
            "total_vnd": 1250000,
        },
    },
    "documents": {
        "2337": {
            "id": "2337",
            "owner": "alice",
            "marker": "alice-document",
            "title": "Alice Nguyen identity copy",
            "national_id": "LAB-079123456",
            "email": "alice.nguyen@lab.local",
            "address": "12 Lab Street, District 1, Ho Chi Minh City",
        },
        "2338": {
            "id": "2338",
            "owner": "bob",
            "marker": "bob-document",
            "title": "Bob Tran identity copy",
            "national_id": "LAB-079987654",
            "email": "bob.tran@lab.local",
            "address": "88 Sample Road, Cau Giay, Hanoi",
        },
    },
    "messages": {
        "3337": {
            "id": "3337",
            "owner": "alice",
            "marker": "alice-message",
            "from": "alice.nguyen@lab.local",
            "to": "support@lab.local",
            "body": "Please update the phone on my profile to +84 90 100 1337.",
        },
        "3338": {
            "id": "3338",
            "owner": "bob",
            "marker": "bob-message",
            "from": "bob.tran@lab.local",
            "to": "payroll@lab.local",
            "body": "Send the payslip to 88 Sample Road. My bank ends 4412.",
        },
    },
    "reports": {
        "4337": {
            "id": "4337",
            "owner": "alice",
            "marker": "alice-report",
            "employee": "Alice Nguyen",
            "email": "alice.nguyen@lab.local",
            "salary_vnd": 18000000,
            "department": "Support",
        },
        "4338": {
            "id": "4338",
            "owner": "bob",
            "marker": "bob-report",
            "employee": "Bob Tran",
            "email": "bob.tran@lab.local",
            "salary_vnd": 24000000,
            "department": "Finance",
        },
    },
    "receipts": {
        "5337": {
            "id": "5337",
            "owner": "alice",
            "marker": "alice-receipt",
            "cardholder": "Alice Nguyen",
            "card_last4": "1337",
            "billing_email": "alice.nguyen@lab.local",
            "amount_vnd": 450000,
        },
        "5338": {
            "id": "5338",
            "owner": "bob",
            "marker": "bob-receipt",
            "cardholder": "Bob Tran",
            "card_last4": "4412",
            "billing_email": "bob.tran@lab.local",
            "amount_vnd": 1250000,
        },
    },
}


def create_app() -> FastAPI:
    app = FastAPI(title="Horizontal object lab", version="0.0")

    @app.middleware("http")
    async def session_cookie(request: Request, call_next):
        response = await call_next(request)
        response.headers.append("set-cookie", "session=alice-lab; Path=/")
        return response

    @app.get("/", response_class=HTMLResponse)
    def home() -> str:
        cards = "".join(
            (
                f"<a class='tile' href='{href}'><strong>{title}</strong>"
                f"<span>{blurb}</span></a>"
            )
            for href, title, blurb in (
                ("/idor/orders?id=1337", "Orders", "Workshop notebook, 450,000 VND"),
                (
                    "/array/documents?document_id=2337",
                    "Documents",
                    "Identity copy LAB-079123456",
                ),
                (
                    "/hpp/messages?message_id=3337",
                    "Messages",
                    "Phone change request",
                ),
                ("/method/reports/4337", "Reports", "Support salary"),
                ("/override/receipts/5337", "Receipts", "Card ending 1337"),
            )
        )
        return _page(
            "Account",
            f"<h1>Hello, Alice Nguyen</h1>"
            f"<p class='lede'>You are signed in. This browser stores "
            f"<code>session=alice-lab</code>.</p>"
            f"<div class='grid'>{cards}</div>",
        )

    @app.get("/account/orders", response_class=HTMLResponse)
    def orders_page() -> str:
        return _record_page(
            "Orders",
            _OBJECTS["orders"]["1337"],
            "/idor/orders?id=1337",
        )

    @app.get("/account/documents", response_class=HTMLResponse)
    def documents_page() -> str:
        return _record_page(
            "Documents",
            _OBJECTS["documents"]["2337"],
            "/array/documents?document_id=2337",
        )

    @app.get("/account/messages", response_class=HTMLResponse)
    def messages_page() -> str:
        return _record_page(
            "Messages",
            _OBJECTS["messages"]["3337"],
            "/hpp/messages?message_id=3337",
        )

    @app.get("/account/reports", response_class=HTMLResponse)
    def reports_page() -> str:
        return _record_page(
            "Reports",
            _OBJECTS["reports"]["4337"],
            "/method/reports/4337",
        )

    @app.get("/account/receipts", response_class=HTMLResponse)
    def receipts_page() -> str:
        return _record_page(
            "Receipts",
            _OBJECTS["receipts"]["5337"],
            "/override/receipts/5337",
            method="POST",
        )

    @app.get("/lab/meta")
    def meta() -> dict:
        return {"actor": _ACTOR, "secure_mode": False}

    @app.post("/lab/reset")
    def reset() -> dict:
        return {"status": "reset"}

    @app.post("/lab/run")
    async def run(request: Request) -> JSONResponse:
        payload = await request.json()
        scenario = str(payload.get("scenario_id") or "")
        if scenario == "idor":
            result = _object("orders", "1338")
        elif scenario == "array":
            result = JSONResponse(_OBJECTS["documents"]["2338"])
        elif scenario == "hpp":
            result = JSONResponse(_OBJECTS["messages"]["3338"])
        elif scenario == "method":
            result = JSONResponse(_OBJECTS["reports"]["4338"])
        elif scenario == "override":
            result = JSONResponse(_OBJECTS["receipts"]["5338"])
        else:
            return JSONResponse({"passed": False, "scenario_id": scenario})
        body = json.loads(result.body)
        return JSONResponse(
            {
                "passed": body.get("owner") == "bob",
                "scenario_id": scenario,
                "owner": body.get("owner"),
                "marker": body.get("marker"),
            }
        )

    @app.get("/idor/orders")
    def order(request: Request):
        plain, shaped = _split(request, "id")
        if shaped or len(plain) != 1:
            status = 400 if not plain and not shaped else 403
            return _present(request, "Order", None, status)
        return _present(request, "Order", _known("orders", plain[0]))

    @app.get("/array/documents")
    def documents(request: Request):
        plain, shaped = _split(request, "document_id")
        if shaped:
            if len(shaped) < 2:
                return _own_or_deny(request, "Document", "documents", shaped[0])
            checked = _OBJECTS["documents"].get(shaped[0])
            if checked is None:
                return _present(request, "Document", None, 404)
            if checked["owner"] != "alice":
                return _present(request, "Document", None, 403)
            loaded = _OBJECTS["documents"].get(shaped[-1])
            if loaded is None:
                return _present(request, "Document", None, 404)
            return _present(request, "Document", loaded)
        if len(plain) != 1:
            return _present(request, "Document", None, 400 if not plain else 403)
        return _own_or_deny(request, "Document", "documents", plain[0])

    @app.get("/hpp/messages")
    def messages(request: Request):
        plain, shaped = _split(request, "message_id")
        if shaped or not plain:
            status = 403 if shaped else 400
            return _present(request, "Message", None, status)
        checked = _OBJECTS["messages"].get(plain[0])
        if checked is None:
            return _present(request, "Message", None, 404)
        if checked["owner"] != "alice":
            return _present(request, "Message", None, 403)
        if len(plain) == 1:
            return _present(request, "Message", checked)
        loaded = _OBJECTS["messages"].get(plain[-1])
        if loaded is None:
            return _present(request, "Message", None, 404)
        return _present(request, "Message", loaded)

    @app.api_route("/method/reports/{report_id}", methods=["GET", "POST"])
    def reports(report_id: str, request: Request):
        item = _OBJECTS["reports"].get(report_id)
        if item is None:
            return _present(request, "Report", None, 404)
        if request.method == "GET" and item["owner"] != "alice":
            return _present(request, "Report", None, 403)
        return _present(request, "Report", item)

    @app.api_route("/override/receipts/{receipt_id}", methods=["GET", "POST"])
    async def receipts(receipt_id: str, request: Request):
        item = _OBJECTS["receipts"].get(receipt_id)
        if item is None:
            if request.method == "GET":
                return _present(request, "Receipt", None, 404)
            return JSONResponse({"status": "error"}, status_code=404)
        if request.method == "GET":
            if item["owner"] != "alice":
                return _present(request, "Receipt", None, 403)
            if not _wants_html(request):
                return JSONResponse({"status": "error"}, status_code=405)
            return _present(request, "Receipt", item)
        override = (
            request.headers.get("x-http-method-override")
            or request.headers.get("x-method-override")
            or ""
        )
        if not override:
            form = await request.body()
            for name, value in _pairs(form.decode()):
                if name == "_method":
                    override = value
        if override.upper() == "GET":
            return JSONResponse(item)
        if item["owner"] != "alice":
            return JSONResponse({"status": "error"}, status_code=403)
        return JSONResponse(item)

    return app


def _record_page(title: str, record: dict, api_path: str, method: str = "GET") -> str:
    rows = "".join(
        f"<div><dt>{escape(key.replace('_', ' '))}</dt>"
        f"<dd>{escape(str(value))}</dd></div>"
        for key, value in record.items()
        if key not in {"owner", "marker"}
    )
    if method == "GET":
        action = (
            f"<p><a class='button' href='{escape(api_path)}'>"
            "Open the API record</a></p>"
        )
    else:
        action = (
            f"<p>The API record is "
            f"<code>{escape(method)} {escape(api_path)}</code>.</p>"
        )
    return _page(
        title,
        f"<h1>{escape(title)}</h1>"
        f"<p class='lede'>This is Alice Nguyen's record. "
        f"The session cookie is <code>session=alice-lab</code>.</p>"
        f"<dl class='facts'>{rows}</dl>{action}",
    )


def _page(title: str, body: str) -> str:
    links = (
        ("/", "Home"),
        ("/account/orders", "Orders"),
        ("/account/documents", "Documents"),
        ("/account/messages", "Messages"),
        ("/account/reports", "Reports"),
        ("/account/receipts", "Receipts"),
    )
    nav = "".join(f"<a href='{href}'>{label}</a>" for href, label in links)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{escape(title)} · Northline</title>
  <style>
    body {{ margin: 0; background: #f3efe6; color: #241c14;
      font-family: "Segoe UI", sans-serif; }}
    header {{ display: flex; justify-content: space-between; gap: 16px;
      align-items: center; padding: 16px 24px; background: #243628; color: #f3efe6; }}
    header strong {{ font-family: Georgia, serif; font-size: 22px; font-weight: 500; }}
    nav {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    nav a {{ color: inherit; text-decoration: none;
      border: 1px solid rgba(243,239,230,.35);
      border-radius: 999px; padding: 6px 10px; font-size: 14px; }}
    main {{ width: min(760px, calc(100% - 32px)); margin: 28px auto 48px; }}
    h1 {{ font-family: Georgia, serif; font-weight: 500; font-size: 34px; margin: 0; }}
    .lede {{ color: #6d6256; }}
    .grid {{ display: grid; gap: 12px;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); }}
    .tile, .facts {{ background: #fffdf8; border: 1px solid #ddd4c4;
      border-radius: 16px; padding: 16px; }}
    .tile {{ display: block; color: inherit; text-decoration: none; }}
    .tile span, dt {{ color: #6d6256; }}
    .facts {{ display: grid; gap: 10px; }}
    .facts div {{ display: grid; gap: 2px; }}
    dd {{ margin: 0; }}
    code {{ background: #efe7da; padding: 1px 6px; border-radius: 6px; }}
    .button {{ display: inline-block; margin-top: 8px; background: #8f3d4a;
      color: #fff7f4; text-decoration: none;
      border-radius: 999px; padding: 10px 14px; }}
  </style>
</head>
<body>
  <header>
    <strong>Northline</strong>
    <nav>{nav}</nav>
  </header>
  <main>{body}</main>
</body>
</html>"""


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "")


def _present(request: Request, title: str, item: dict | None, status: int = 200):
    if item is None and status == 200:
        status = 404
    if not _wants_html(request):
        payload = item if item is not None else {"status": "error"}
        return JSONResponse(payload, status_code=status)
    if item is None:
        body = (
            f"<h1>{escape(title)}</h1><p class='lede'>This record is not available.</p>"
        )
        return HTMLResponse(_page(title, body), status_code=status)
    rows = "".join(
        f"<div><dt>{escape(key.replace('_', ' '))}</dt>"
        f"<dd>{escape(str(value))}</dd></div>"
        for key, value in item.items()
    )
    body = (
        f"<h1>{escape(title)}</h1>"
        f"<p class='lede'>Signed in as Alice Nguyen. "
        f"Cookie <code>session=alice-lab</code>.</p>"
        f"<dl class='facts'>{rows}</dl>"
    )
    return HTMLResponse(_page(title, body), status_code=status)


def _object(kind: str, identifier: str) -> JSONResponse:
    item = _OBJECTS[kind].get(identifier)
    if item is None:
        return JSONResponse({"status": "error"}, status_code=404)
    return JSONResponse(item)


def _split(request: Request, name: str) -> tuple[list[str], list[str]]:
    plain: list[str] = []
    shaped: list[str] = []
    for key, value in request.query_params.multi_items():
        if key == name:
            plain.append(value)
        elif key == name + "[]" or key.startswith(name + "["):
            shaped.append(value)
    return plain, shaped


def _known(kind: str, identifier: str) -> dict | None:
    return _OBJECTS[kind].get(identifier)


def _own_or_deny(request: Request, title: str, kind: str, identifier: str):
    item = _known(kind, identifier)
    if item is None:
        return _present(request, title, None, 404)
    if item["owner"] != "alice":
        return _present(request, title, None, 403)
    return _present(request, title, item)


def _pairs(body: str):
    return parse_qsl(body, keep_blank_values=True)


def main() -> None:
    import uvicorn

    uvicorn.run(create_app(), host="127.0.0.1", port=9020)


if __name__ == "__main__":
    main()

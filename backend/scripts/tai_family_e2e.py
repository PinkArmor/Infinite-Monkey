"""Run every family route and the sequence route against the local demo target.

Starts the deterministic demo target and the backend on loopback, replays one
capture per vulnerability family through `POST /api/v1/family/{family}/analyze`,
replays two labelled captures through `POST /api/v1/sequence/analyze`, and writes
a transcript. Nothing is sent outside 127.0.0.1.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
TARGET = "http://127.0.0.1:9000"
API = "http://127.0.0.1:8000"

Capture = tuple[str, str, str | None]  # method, path, body
Labelled = tuple[Capture, str | None, int | None, dict[str, str]]

FAMILY_CAPTURES: dict[str, Capture] = {
    "sql_injection": ("GET", "/product?productId=1%27", None),
    "nosql_injection": ("GET", "/filter?category=Gifts%27%7C%7C1%7C%7C%27", None),
    "mfa": ("GET", "/login2?debug=1", None),
    "password_reset": ("POST", "/forgot-password", "username=wiener"),
    "vertical_access_control": ("GET", "/admin", None),
}

# The sequence rules need the pre-auth cookie carried forward (MFA) and two
# different session credentials on the same admin endpoint (vertical access).
SEQUENCES: dict[str, list[Labelled]] = {
    "mfa": [
        (("POST", "/login", ""), None, 1, {}),
        (("GET", "/my-account", None), None, 2, {"Cookie": "session=preauth-demo"}),
    ],
    "vertical_access_control": [
        (("GET", "/admin", None), "low", None, {"Cookie": "session=low-demo"}),
        (("GET", "/admin", None), "high", None, {"Cookie": "session=high-demo"}),
    ],
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep the 3xx itself: the MFA rule reads Location and Set-Cookie off it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def call(
    url: str, method: str, body: str | None, headers: dict[str, str]
) -> tuple[int, dict[str, str], str]:
    data = body.encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _OPENER.open(request, timeout=15) as response:
            return (
                response.status,
                dict(response.headers),
                response.read().decode("utf-8", errors="replace"),
            )
    except urllib.error.HTTPError as error:  # A 4xx/5xx body is still evidence.
        return (
            error.code,
            dict(error.headers),
            error.read().decode("utf-8", errors="replace"),
        )


def capture(
    method: str, path: str, body: str | None, extra: dict[str, str] | None = None
) -> dict[str, object]:
    headers = {"Host": "127.0.0.1:9000"}
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    headers.update(extra or {})
    status, response_headers, response_body = call(TARGET + path, method, body, headers)
    query = path.split("?", 1)[1] if "?" in path else ""
    parameters = dict(item.split("=", 1) for item in query.split("&") if "=" in item)
    return {
        "request": {
            "method": method,
            "url": TARGET + path,
            "headers": headers,
            "body": body,
            "parameters": parameters,
        },
        "response": {
            "status_code": status,
            "headers": {k: v for k, v in response_headers.items()},
            "body": response_body,
        },
    }


def post_json(path: str, payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    status, _, body = call(
        API + path,
        "POST",
        json.dumps(payload),
        {"Content-Type": "application/json"},
    )
    return status, json.loads(body)


def wait_for(url: str, deadline: float) -> bool:
    while time.time() < deadline:
        try:
            call(url, "GET", None, {})
            return True
        except Exception:  # noqa: BLE001 - any failure means "not up yet".
            time.sleep(0.3)
    return False


def main() -> int:
    log_dir = BACKEND.parent / "plan" / "tai-e2e"
    log_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines: list[str] = [f"# Family and sequence routes, live run {stamp}", ""]

    target = subprocess.Popen(
        [sys.executable, "scripts/tai_demo_target.py"],
        cwd=BACKEND,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    backend = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--app-dir",
            ".",
            "--host",
            "127.0.0.1",
            "--port",
            "8000",
        ],
        cwd=BACKEND,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    failures = 0
    try:
        deadline = time.time() + 60
        if not wait_for(TARGET + "/", deadline) or not wait_for(
            API + "/docs", deadline
        ):
            print("demo target or backend did not start", file=sys.stderr)
            return 1

        for family, (method, path, body) in FAMILY_CAPTURES.items():
            transaction = capture(method, path, body)
            status, payload = post_json(f"/api/v1/family/{family}/analyze", transaction)
            findings = payload.get("findings", []) if isinstance(payload, dict) else []
            rules = [item.get("rule_id") or item.get("weakness") for item in findings]
            ok = (
                status == 200
                and isinstance(payload, dict)
                and payload.get("status") != "error"
            )
            failures += 0 if ok else 1
            lines += [
                f"## family {family}",
                f"- capture: {method} {path} -> {transaction['response']['status_code']}",
                f"- POST /api/v1/family/{family}/analyze -> HTTP {status}",
                f"- findings: {len(findings)} {rules}",
                "",
            ]
            print(f"{family}: HTTP {status}, {len(findings)} finding(s)")

        for family, steps in SEQUENCES.items():
            items = []
            for (method, path, body), role, step, extra in steps:
                item: dict[str, object] = {
                    "transaction": capture(method, path, body, extra)
                }
                if role is not None:
                    item["role"] = role
                if step is not None:
                    item["step"] = step
                items.append(item)
            status, payload = post_json(
                "/api/v1/sequence/analyze", {"family": family, "items": items}
            )
            findings = payload.get("findings", []) if isinstance(payload, dict) else []
            rules = [item.get("rule_id") or item.get("weakness") for item in findings]
            ok = (
                status == 200
                and isinstance(payload, dict)
                and payload.get("status") != "error"
            )
            failures += 0 if ok else 1
            lines += [
                f"## sequence {family}",
                f"- captures: {[f'{m} {p}' for (m, p, _), _, _, _ in steps]}",
                f"- POST /api/v1/sequence/analyze -> HTTP {status}",
                f"- findings: {len(findings)} {rules}",
                "",
            ]
            print(f"sequence {family}: HTTP {status}, {len(findings)} finding(s)")
    finally:
        for process in (backend, target):
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()

    lines += [f"routes with a non-200 or error payload: {failures}", ""]
    out = log_dir / f"{stamp}-family-and-sequence.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"transcript: {out}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

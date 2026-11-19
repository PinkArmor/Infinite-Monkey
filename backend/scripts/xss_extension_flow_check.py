"""Drive the remaining Academy labs through the same buttons as the extension.

Order for each lab: analyze, Create Active Plan, choose that lab's input,
Run Active Agent, then Confirm Execution when that button is enabled. When
Confirm stays off and Try Bypass Payloads is enabled, press Bypass. After
Bypass sends a payload, press Confirm Execution on that payload.

Credentials come from ACADEMY_EMAIL and ACADEMY_PASSWORD. The three labs
already checked in Burp are skipped.

    python scripts/xss_extension_flow_check.py
    python scripts/xss_extension_flow_check.py --lab jquery_href
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

os.environ.setdefault("ANALYZER_MODE", "llm_context")
os.environ.setdefault("LLM_TIMEOUT_SECONDS", "120")
if "cursor-sandbox-cache" in os.environ.get("PLAYWRIGHT_BROWSERS_PATH", ""):
    os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(
        Path.home() / "AppData" / "Local" / "ms-playwright"
    )

import xss_academy_check as academy
from fastapi.testclient import TestClient
from playwright.sync_api import sync_playwright

from app.main import create_app
from app.services.xss_lab_sheet import LABS, lab_by_id

SKIPPED = {"reflected_html", "stored_html"}
CONFIRM_CLASS = "possible_xss_needs_browser_verify"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab", action="append", default=[])
    args = parser.parse_args()
    email = os.environ.get("ACADEMY_EMAIL", "").strip()
    password = os.environ.get("ACADEMY_PASSWORD", "").strip()
    if not email or not password:
        print("Set ACADEMY_EMAIL and ACADEMY_PASSWORD.", file=sys.stderr)
        return 2
    selected = (
        [lab_by_id(item) for item in args.lab]
        if args.lab
        else [item for item in LABS if item.lab_id not in SKIPPED]
    )
    captured = capture_all(email, password, selected)
    client = TestClient(create_app())
    results = []
    for lab, transaction, error in captured:
        if error:
            row = {
                "lab_id": lab.lab_id,
                "stage": "capture",
                "ok": False,
                "detail": error,
            }
        else:
            row = press_buttons(client, lab, transaction)
        results.append(row)
        print(json.dumps(row), flush=True)
    failed = [item for item in results if not item["ok"]]
    return 1 if failed else 0


def capture_all(email: str, password: str, labs: list) -> list[tuple]:
    found = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        context = browser.new_context()
        page = context.new_page()
        page.set_default_timeout(20000)
        academy.login(page, email, password)
        for lab in labs:
            print(f"capture {lab.lab_id}", flush=True)
            try:
                page, origin = academy.open_lab(page, lab.academy_path)
                url = _capture_url(page, origin, lab)
                response = page.goto(url, wait_until="domcontentloaded", timeout=30000)
                body = ""
                status = 200
                if response is not None:
                    status = response.status
                    try:
                        body = response.text()
                    except Exception:
                        body = ""
                cookie = "; ".join(
                    f"{item['name']}={item['value']}"
                    for item in context.cookies(origin)
                )
                transaction = {
                    "request": {
                        "method": "GET",
                        "url": url,
                        "header_entries": [
                            {"name": "Cookie", "value": cookie},
                            {"name": "Accept", "value": "text/html"},
                        ],
                    },
                    "response": {
                        "status_code": status,
                        "header_entries": [
                            {"name": "Content-Type", "value": "text/html"}
                        ],
                        "body": body,
                    },
                }
                found.append((lab, transaction, ""))
            except Exception as exc:
                found.append((lab, None, f"{type(exc).__name__}: {exc}"))
        context.close()
        browser.close()
    return found


def _capture_url(page, origin: str, lab) -> str:
    if lab.parameter == "returnPath":
        return f"{origin}/feedback?returnPath=/"
    if lab.parameter == "storeId":
        return f"{origin}/product?productId=1"
    if lab.location == "form":
        post = academy._clean_post(page, origin)
        if not post:
            raise RuntimeError("no blog post page")
        return post
    return f"{origin}/?search=Attendance"


def press_buttons(client: TestClient, lab, transaction: dict) -> dict:
    analysis = client.post("/api/v1/analyze", json=transaction)
    if analysis.status_code != 200:
        return _row(lab, "analyze", False, analysis.text[:500])
    analyzed = analysis.json()
    findings = [item.get("weakness", "") for item in analyzed.get("findings", [])]
    body = transaction["response"]["body"]
    page_marks = {
        "body_chars": len(body),
        "innerHTML": "innerHTML" in body,
        "URLSearchParams": "URLSearchParams" in body,
        "document.write": "document.write" in body,
        "searchResults.js": "searchResults.js" in body,
    }
    scope = analyzed.get("analysis_scope") or {}
    plan_response = client.post(
        "/api/v1/xss/active/plan", json={"transaction": transaction}
    )
    if plan_response.status_code != 200:
        return _row(lab, "plan", False, plan_response.text[:500], findings=findings)
    plan = plan_response.json()
    names = [item["name"] for item in plan["candidates"]]
    selected = next(
        (item for item in plan["candidates"] if item["name"] == lab.parameter),
        None,
    )
    if selected is None:
        return _row(
            lab,
            "candidate",
            False,
            f"{lab.parameter} is not in {names}",
            findings=findings,
            page=page_marks,
            eligible=scope.get("eligible_candidates"),
        )
    run_response = client.post(
        "/api/v1/xss/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": selected["candidate_id"],
            "user_confirmed": True,
        },
    )
    if run_response.status_code != 200:
        return _row(lab, "active", False, run_response.text[:500], findings=findings)
    active = _wait(
        client, f"/api/v1/xss/active/runs/{run_response.json()['run_id']}", "state"
    )
    classification = (active.get("result") or {}).get("final_classification")
    base = {
        "findings": findings,
        "eligible": scope.get("eligible_candidates"),
        "candidates": names,
        "classification": classification,
        "verification": (active.get("evidence_summary") or {}).get(
            "verification_status"
        ),
        "page": page_marks,
    }
    if _confirm_enabled(active):
        return _confirm(client, lab, active, base)
    if _bypass_enabled(active):
        bypass = _bypass(client, lab, active, base)
        if not bypass["ok"]:
            return bypass
        return _confirm(
            client, lab, active, base, bypass_run_id=bypass["bypass_run_id"]
        )
    detail = f"Confirm and Bypass are both off after {classification}"
    if classification == "inconclusive":
        detail = (
            f"{detail}: "
            f"{active.get('error') or (active.get('result') or {}).get('explanation')}"
        )
    return _row(
        lab,
        "buttons",
        False,
        detail,
        **base,
    )


def _confirm(
    client: TestClient, lab, active: dict, base: dict, bypass_run_id: str | None = None
) -> dict:
    body = {
        "source_active_run_id": active["run_id"],
        "candidate_id": active["selected_candidate"]["candidate_id"],
        "user_confirmed": True,
        "mode": "headless",
    }
    if bypass_run_id:
        body["bypass_run_id"] = bypass_run_id
    started = client.post("/api/v1/xss/browser-verifications", json=body)
    if started.status_code != 200:
        return _row(lab, "confirm", False, started.text[:500], **base)
    final = _wait(
        client,
        f"/api/v1/xss/browser-verifications/{started.json()['verification_id']}",
        "state",
        done={"completed", "failed", "cancelled"},
    )
    verdict = final.get("verdict")
    attempts = [
        {
            "payload_id": item.get("payload_id"),
            "source": item.get("payload_source"),
            "executed": item.get("executed"),
            "preview": (item.get("payload_template_preview") or "")[:80],
        }
        for item in final.get("payload_attempts") or []
    ]
    dialog = any(
        signal.get("signal_type") == "dialog_marker" and signal.get("observed")
        for attempt in final.get("payload_attempts") or []
        for signal in attempt.get("attack_signals") or []
    )
    return _row(
        lab,
        "confirm",
        verdict == "confirmed_xss",
        f"verdict={verdict} dialog={dialog} limits={final.get('limitations')}",
        attempts=attempts,
        **base,
    )


def _bypass(client: TestClient, lab, active: dict, base: dict) -> dict:
    started = client.post(
        "/api/v1/xss/bypass-runs",
        json={
            "source_active_run_id": active["run_id"],
            "candidate_id": active["selected_candidate"]["candidate_id"],
            "user_confirmed": True,
        },
    )
    if started.status_code != 200:
        return _row(lab, "bypass", False, started.text[:500], **base)
    final = _wait(
        client,
        f"/api/v1/xss/bypass-runs/{started.json()['bypass_run_id']}",
        "state",
        done={"completed", "failed", "cancelled"},
        timeout=420,
    )
    verdict = final.get("verdict")
    sent = any(item.get("executed") for item in final.get("payload_attempts") or [])
    row = _row(lab, "bypass", sent, f"verdict={verdict}", **base)
    row["bypass_run_id"] = final.get("bypass_run_id")
    return row


def _confirm_enabled(run: dict) -> bool:
    result = run.get("result") or {}
    summary = result.get("evidence_summary") or run.get("evidence_summary") or {}
    return (
        run.get("state") == "COMPLETED"
        and result.get("final_classification") == CONFIRM_CLASS
        and summary.get("verification_status") == "passed"
    )


def _bypass_enabled(run: dict) -> bool:
    result = run.get("result") or {}
    candidate = run.get("selected_candidate") or {}
    summary = result.get("evidence_summary") or run.get("evidence_summary") or {}
    encoded = (
        result.get("final_classification") == "harmless_encoded_reflection"
        and summary.get("verification_status") == "passed"
    )
    requested = any(
        item.get("proposed_action") == "REQUEST_BYPASS"
        and item.get("policy_result") == "accepted"
        for item in run.get("decision_trace") or []
    )
    return (
        run.get("state") == "COMPLETED"
        and candidate.get("source") in {"query", "form"}
        and (encoded or requested)
    )


def _wait(
    client: TestClient,
    path: str,
    field: str,
    *,
    done: set[str] | None = None,
    timeout: int = 240,
) -> dict:
    finished = done or {"COMPLETED", "FAILED", "CANCELLED", "STOPPED_BY_LIMIT"}
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        last = client.get(path).json()
        if last.get(field) in finished:
            return last
        time.sleep(1)
    last["detail"] = "timed out"
    return last


def _row(lab, stage: str, ok: bool, detail: str, **extra) -> dict:
    return {"lab_id": lab.lab_id, "stage": stage, "ok": ok, "detail": detail, **extra}


if __name__ == "__main__":
    raise SystemExit(main())

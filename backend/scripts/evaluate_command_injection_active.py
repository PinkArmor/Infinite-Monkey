"""Measure output and bounded timing Command Injection checks on loopback labs."""

import argparse
import json
import time
from urllib.parse import urlencode, urlsplit

import httpx

SESSION_COOKIE = "ci_lab=authorized"
BASELINE_VALUE = "item42"
BACKEND_DEFAULT = "http://127.0.0.1:8000"
LAB_DEFAULT = "http://127.0.0.1:9003"
KINDS = ("query", "form", "json")


def _local_url(value: str) -> str:
    split = urlsplit(value)
    if split.scheme not in {"http", "https"} or split.hostname not in {
        "127.0.0.1",
        "localhost",
        "::1",
    }:
        raise ValueError("The evaluation script accepts loopback URLs only.")
    return value.rstrip("/")


def _transaction(
    client: httpx.Client,
    base: str,
    kind: str,
    vulnerable: bool,
    blind: bool,
    field_name: str,
    session_cookie: str,
):
    route = "/vulnerable/" if vulnerable else "/patched/"
    if blind:
        route += "blind/"
    url = base + route + kind
    headers = {"Cookie": session_cookie, "Accept": "text/plain"}
    method = "GET" if kind == "query" else "POST"
    body = None
    if kind == "query":
        url += "?" + urlencode({field_name: BASELINE_VALUE})
    elif kind == "form":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode({field_name: BASELINE_VALUE})
    else:
        headers["Content-Type"] = "application/json"
        body = json.dumps({field_name: BASELINE_VALUE}, separators=(",", ":"))
    response = client.request(method, url, headers=headers, content=body)
    request_data = {
        "method": method,
        "url": url,
        "headers": headers,
        "header_entries": [
            {"name": name, "value": value} for name, value in headers.items()
        ],
        "body": body,
    }
    response_data = {
        "status_code": response.status_code,
        "headers": dict(response.headers),
        "body": response.text,
    }
    return url, request_data, response_data


def run_case(
    client: httpx.Client,
    backend: str,
    lab: str,
    kind: str,
    vulnerable: bool,
    blind: bool = False,
    field_name: str = "storeId",
    session_cookie: str = SESSION_COOKIE,
    technology_hint: str = "Linux POSIX local training lab",
):
    target, request_data, response_data = _transaction(
        client, lab, kind, vulnerable, blind, field_name, session_cookie
    )
    started = time.perf_counter()
    plan_response = client.post(
        backend + "/api/v1/command-injection/active/plan",
        json={
            "request": request_data,
            "response": response_data,
            "technology_hint": technology_hint,
        },
    )
    plan_response.raise_for_status()
    plan = plan_response.json()
    candidate = next(
        item
        for item in plan["candidates"]
        if item["source"] == {"query": "QUERY", "form": "FORM", "json": "JSON"}[kind]
    )
    run_response = client.post(
        backend + "/api/v1/command-injection/active/runs",
        json={
            "plan_id": plan["plan_id"],
            "candidate_id": candidate["candidate_id"],
            "user_confirmed": True,
        },
    )
    run_response.raise_for_status()
    run = run_response.json()
    while run["state"] in {"QUEUED", "RUNNING"}:
        time.sleep(0.1)
        response = client.get(
            backend + "/api/v1/command-injection/active/runs/" + run["run_id"]
        )
        response.raise_for_status()
        run = response.json()
    return {
        "target": target,
        "ground_truth": "vulnerable" if vulnerable else "patched",
        "scenario": "blind" if blind else "output",
        "input_source": candidate["source"],
        "planner_source": plan["planner_source"],
        "state": run["state"],
        "error": run.get("error"),
        "verdict": None if run.get("result") is None else run["result"]["verdict"],
        "confidence": None
        if run.get("result") is None
        else run["result"]["confidence"],
        "request_count": run["request_budget_used"],
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "exchanges": run["exchanges"],
        "explanation": None
        if run.get("result") is None
        else run["result"]["explanation"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", default=BACKEND_DEFAULT)
    parser.add_argument("--lab", default=LAB_DEFAULT)
    parser.add_argument("--cookie", default=SESSION_COOKIE)
    parser.add_argument("--query-name", default="storeId")
    parser.add_argument("--form-name", default="storeId")
    parser.add_argument("--json-name", default="storeId")
    parser.add_argument("--technology-hint", default="Linux POSIX local training lab")
    args = parser.parse_args()
    backend = _local_url(args.backend)
    lab = _local_url(args.lab)
    with httpx.Client(timeout=180, follow_redirects=False, trust_env=False) as client:
        cases = [
            (kind, vulnerable, False) for kind in KINDS for vulnerable in (True, False)
        ]
        cases.extend(
            (kind, vulnerable, True) for kind in KINDS for vulnerable in (True, False)
        )
        results = [
            run_case(
                client,
                backend,
                lab,
                kind,
                vulnerable,
                blind,
                {
                    "query": args.query_name,
                    "form": args.form_name,
                    "json": args.json_name,
                }[kind],
                args.cookie,
                args.technology_hint,
            )
            for kind, vulnerable, blind in cases
        ]
    vulnerable = [row for row in results if row["ground_truth"] == "vulnerable"]
    patched = [row for row in results if row["ground_truth"] == "patched"]
    positive_verdicts = {"confirmed_output", "confirmed_time_based"}
    true_positive = sum(row["verdict"] in positive_verdicts for row in vulnerable)
    false_positive = sum(row["verdict"] in positive_verdicts for row in patched)
    aggregate = {
        "cases": len(results),
        "vulnerable_cases": len(vulnerable),
        "patched_cases": len(patched),
        "detection_rate": round(true_positive / len(vulnerable), 3),
        "false_positive_rate": round(false_positive / len(patched), 3),
        "mean_active_requests": round(
            sum(row["request_count"] for row in results) / len(results), 3
        ),
        "mean_elapsed_seconds": round(
            sum(row["elapsed_seconds"] for row in results) / len(results), 3
        ),
    }
    print(json.dumps({"aggregate": aggregate, "results": results}, indent=2))


if __name__ == "__main__":
    main()

"""Chạy luồng Preliminary Test + Behavioral Analysis qua API để lấy giá trị mong đợi cho
`huong_dan_burp.md` (mục G). Đây KHÔNG phải ảnh chụp trong Burp: nó chỉ gọi đúng các route
mà hai tab đó gọi, với lựa chọn mặc định của giao diện.

    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/g_luot_mau.py
"""

import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import harness  # noqa: E402

TARGETS = [
    ("vulnerable", "/vulnerable/product?productId=1"),
    ("patched", "/patched/product?productId=1"),
]


def one(tuyen: str) -> dict:
    record = {"ma_ca": tuyen, "started_at": harness.now(), "notes": [], "lab_requests": [],
              "backend_calls": []}
    ctx = harness.Context(record)
    case = {"cong": "9009", "tuyen": tuyen, "headers": "{}", "body": "", "phuong_thuc": "GET"}
    transaction = harness.capture(ctx, case)
    ctx.call("POST", "triage", transaction)
    _, surface = ctx.call("POST", "preliminary/inputs", {"transaction": transaction})
    # Giao diện tick sẵn input `suggested` và nhóm khảo sát `default`, ngân sách mặc định.
    body = {
        "transaction": transaction,
        "input_ids": [i["input_id"] for i in surface["inputs"] if i.get("suggested")],
        "profiles": [p["profile_id"] for p in surface["profiles"] if p.get("default")],
        "custom_payloads": [],
        "custom_mode": "append",
        "request_budget": surface["request_budget_default"],
        "user_confirmed": True,
    }
    _, run = ctx.call("POST", "preliminary/runs", body)
    _, run = ctx.poll(f"preliminary/runs/{run['run_id']}",
                      lambda p: p.get("state") not in {"QUEUED", "RUNNING"}, 0.4, 120)
    recommended = [r for r in run.get("recommendations", []) if r.get("priority") == "recommended"]
    summary = {
        "tuyen": tuyen,
        "inputs_ticked": body["input_ids"],
        "profiles_ticked": body["profiles"],
        "request_budget": body["request_budget"],
        "state": run.get("state"),
        "requests_sent": run.get("request_budget_used"),
        "observations": [
            {k: o.get(k) for k in ("observation_id", "input_id", "kind", "strength", "families",
                                   "summary")}
            for o in run.get("observations", [])
        ],
        "recommended": [r.get("family") for r in recommended],
        "recommendations": [
            {k: r.get(k) for k in ("family", "priority", "reason")}
            for r in run.get("recommendations", [])
        ],
    }
    # Hộp thoại Run Recommended Tests: giữ tick Active probing, chạy SQL Injection.
    time.sleep(0.2)
    _, probe = ctx.call("POST", "family/sql_injection/probe", {
        "transaction": transaction, "input_ids": body["input_ids"],
        "request_budget": surface["request_budget_default"], "user_confirmed": True})
    findings = probe.get("findings", [])
    locations = {e.get("location") for f in findings for e in f.get("evidence", [])}
    summary["probe"] = {
        "requests_used": (probe.get("probe") or {}).get("requests_used"),
        "findings": [{k: f.get(k) for k in ("weakness", "severity", "confidence")}
                     for f in findings],
        "ui_status": "Confirmed" if "probe.confirmation" in locations
        else "Needs verification" if any(str(x).startswith("probe.") for x in locations)
        else "0 Finding",
    }
    ctx.close()
    record["summary"] = summary
    return record


def main() -> None:
    out = harness.RAW / "G_luot_mau_9009.json"
    records = [one(tuyen) for _, tuyen in TARGETS]
    out.write_text(json.dumps(records, ensure_ascii=False, indent=1), encoding="utf-8")
    for record in records:
        print(json.dumps(record["summary"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()

"""Phần H: chạy lại qua API các request sạch của cases/H_request_sach.csv.

Trước khi chạy: Backend (cổng 8000, không biến môi trường), lab SQL Injection cổng 9009 và
trang giả lập cổng 9000 (`python backend/scripts/tai_demo_target.py`) đang bật.

    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/h_request_sach.py <tag>

Mỗi dòng gọi đúng các route mà tab Preliminary Test và hộp thoại Run Recommended Tests gọi,
với lựa chọn mặc định của giao diện (như scripts/g_luot_mau.py của đợt 07/12):
  H-1, H-2, H-3, H-5: triage, preliminary/inputs, preliminary/runs, family/sql_injection/probe
  H-4:                triage, preliminary/inputs, preliminary/runs (không chạy phép thử chủ động)
  H-6, H-7:           triage, preliminary/inputs, family/sql_injection/probe (lời gọi thêm)
Đây là các lượt chạy thử, không tính precision hay recall.
"""

import csv
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import harness  # noqa: E402

SURVEY = {"H-1", "H-2", "H-3", "H-4", "H-5"}
PROBE = {"H-1", "H-2", "H-3", "H-5", "H-6", "H-7"}


def one(row: dict) -> dict:
    record = {"ma_ca": row["ma_ca"], "started_at": harness.now(), "notes": [],
              "lab_requests": [], "backend_calls": []}
    ctx = harness.Context(record)
    case = {"cong": row["cong"], "tuyen": row["tuyen"], "headers": "{}", "body": "",
            "phuong_thuc": "GET"}
    transaction = harness.capture(ctx, case)
    ctx.call("POST", "triage", transaction)
    _, surface = ctx.call("POST", "preliminary/inputs", {"transaction": transaction})
    input_ids = [i["input_id"] for i in surface["inputs"] if i.get("suggested")]
    budget = surface["request_budget_default"]
    summary = {"ma_ca": row["ma_ca"], "cong": row["cong"], "tuyen": row["tuyen"],
               "inputs_ticked": input_ids, "request_budget": budget}
    if row["ma_ca"] in SURVEY:
        body = {
            "transaction": transaction,
            "input_ids": input_ids,
            "profiles": [p["profile_id"] for p in surface["profiles"] if p.get("default")],
            "custom_payloads": [],
            "custom_mode": "append",
            "request_budget": budget,
            "user_confirmed": True,
        }
        _, run = ctx.call("POST", "preliminary/runs", body)
        _, run = ctx.poll(f"preliminary/runs/{run['run_id']}",
                          lambda p: p.get("state") not in {"QUEUED", "RUNNING"}, 0.4, 120)
        summary["khao_sat"] = {
            "state": run.get("state"),
            "so_request": run.get("request_budget_used"),
            "so_quan_sat": len(run.get("observations", [])),
            "de_xuat": [{k: r.get(k) for k in ("family", "priority")}
                        for r in run.get("recommendations", [])
                        if r.get("priority") in {"recommended", "low_priority", "low"}],
            "moi_de_xuat": [{k: r.get(k) for k in ("family", "priority", "reason")}
                            for r in run.get("recommendations", [])],
        }
    if row["ma_ca"] in PROBE:
        time.sleep(0.2)
        _, probe = ctx.call("POST", "family/sql_injection/probe", {
            "transaction": transaction, "input_ids": input_ids,
            "request_budget": budget, "user_confirmed": True})
        findings = probe.get("findings", [])
        locations = {e.get("location") for f in findings for e in f.get("evidence", [])}
        summary["phep_thu"] = {
            "so_request": (probe.get("probe") or {}).get("requests_used"),
            "findings": [{k: f.get(k) for k in ("weakness", "severity", "confidence")}
                         for f in findings],
            "bang_chung": sorted(str(x) for x in locations),
            "trang_thai": "Confirmed" if "probe.confirmation" in locations
            else "Needs verification" if any(str(x).startswith("probe.") for x in locations)
            else "0 Finding",
        }
    ctx.close()
    record["summary"] = summary
    return record


def main() -> None:
    tag = sys.argv[1]
    out = harness.RAW / f"H_request_sach_{tag}.json"
    if out.exists():
        raise SystemExit(f"{out} đã có; chọn tag khác")
    with (harness.CASES / "H_request_sach.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    records = [one(row) for row in rows]
    out.write_text(json.dumps(records, ensure_ascii=False, indent=1), encoding="utf-8")
    for record in records:
        print(json.dumps(record["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()

"""Adapter họ SQL Injection cho bộ F2: chuỗi lời gọi của Extension từ một request sạch.

Sau /triage và /preliminary/inputs mà harness.py đã gọi:
  1. Tab Preliminary Test, nút Run: POST preliminary/runs với input `suggested`, nhóm khảo sát
     `default` và ngân sách mặc định mà /preliminary/inputs trả về; hỏi lại tới khi xong.
  2. Hộp thoại Run Recommended Tests, giữ tick Active probing: POST family/sql_injection/probe
     với cùng danh sách input và cùng ngân sách.
Chế độ rule, mô hình không tham gia. Cùng chuỗi với scripts/g_luot_mau.py.

nhan_ui theo ui/JobSummary.java (nhánh "A specialised probe run", probeVerification): Confirmed
khi một Finding có bằng chứng ở vị trí probe.confirmation; Needs verification khi chỉ có bằng
chứng probe.* khác; còn lại Not confirmed.
"""

DONE = {"QUEUED", "RUNNING"}


def run(ctx, case, transaction) -> dict:
    status, surface = ctx.call("POST", "preliminary/inputs", {"transaction": transaction})
    if status != 200:
        return {"ket_luan_goc": "", "nhan_ui": "Failed", "loi": f"preliminary/inputs HTTP {status}"}
    inputs = [i["input_id"] for i in surface["inputs"] if i.get("suggested")]
    budget = surface["request_budget_default"]
    status, run_ = ctx.call("POST", "preliminary/runs", {
        "transaction": transaction, "input_ids": inputs,
        "profiles": [p["profile_id"] for p in surface["profiles"] if p.get("default")],
        "custom_payloads": [], "custom_mode": "append", "request_budget": budget,
        "user_confirmed": True})
    if status != 200:
        return {"ket_luan_goc": "", "nhan_ui": "Failed", "loi": f"preliminary/runs HTTP {status}"}
    _, run_ = ctx.poll(f"preliminary/runs/{run_['run_id']}",
                       lambda p: p.get("state") not in DONE, 0.4, 120)
    recommended = sorted(r.get("family") for r in run_.get("recommendations", [])
                         if r.get("priority") == "recommended")
    status, probe = ctx.call("POST", "family/sql_injection/probe", {
        "transaction": transaction, "input_ids": inputs, "request_budget": budget,
        "user_confirmed": True})
    if status != 200:
        code = ((probe or {}).get("error") or {}).get("code") if isinstance(probe, dict) else ""
        return {"ket_luan_goc": f"recommended={recommended}", "nhan_ui": "Failed",
                "loi": code or f"probe HTTP {status}"}
    findings = probe.get("findings") or []
    locations = {e.get("location") for f in findings for e in f.get("evidence") or []}
    if "probe.confirmation" in locations:
        label = "Confirmed"
    elif any(str(x).startswith("probe.") for x in locations):
        label = "Needs verification"
    else:
        label = "Not confirmed"
    used = (probe.get("probe") or {}).get("requests_used")
    survey = run_.get("request_budget_used")
    return {
        "ket_luan_goc": (f"recommended={recommended}; survey_requests={survey}; "
                         f"probe_requests={used}; findings="
                         + "|".join(str(f.get("weakness")) for f in findings)),
        "nhan_ui": label,
        "confidence": max((f.get("confidence") or 0 for f in findings), default=""),
        "so_request": (survey or 0) + (used or 0),
        "loi": "",
    }

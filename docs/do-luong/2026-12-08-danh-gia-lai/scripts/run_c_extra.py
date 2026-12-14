"""Các kịch bản của mục C không dùng lại ca của mục B: hủy lượt chạy Command Injection và
năm lớp chặn của XXE. Điều kiện hoàn thành của từng kịch bản nằm ở cases/C_kich_ban.csv.

    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/run_c_extra.py <tệp log của lab 9006> <tệp log của lab 9003> <tag>

Lượt lan1 chạy khi log của lab còn bị đệm (lab chưa bật PYTHONUNBUFFERED), nên phép đếm
"lab nhận thêm bao nhiêu request" của lượt đó không dùng được; lượt lan2 chạy lại với log
ghi ngay.

Hai tệp log là log truy cập uvicorn của lab (start_labs.sh ghi), dùng để đếm số request lab
thật sự nhận trong lúc chạy từng kịch bản.
"""

import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import harness  # noqa: E402

XML_TYPE = {"Content-Type": "application/xml"}


def lab_hits(log: Path, needle: str) -> int:
    return sum(needle in line for line in log.read_text("utf-8", "replace").splitlines())


def xml_request(url: str, body: str) -> dict:
    headers = {"Host": url.split("/")[2], **XML_TYPE}
    return {"method": "POST", "url": url, "headers": headers,
            "header_entries": [{"name": k, "value": v} for k, v in headers.items()],
            "body": body, "parameters": {}}


def xxe_guard(name: str, url: str, body: str, expected_code: str, lab_log: Path) -> dict:
    record = {"ma_ca": name, "started_at": harness.now(), "notes": [], "lab_requests": [],
              "backend_calls": []}
    ctx = harness.Context(record)
    before = lab_hits(lab_log, "/xml")
    status, payload = ctx.call("POST", "xxe/active/plan", {"request": xml_request(url, body)})
    time.sleep(1.0)
    after = lab_hits(lab_log, "/xml")
    ctx.close()
    # Thân request rất dài không cần giữ nguyên trong log.
    sent = record["backend_calls"][0]["request"]["request"]
    if len(sent["body"]) > 600:
        sent["body"] = sent["body"][:300] + f"...[{len(body)} ký tự]..." + sent["body"][-100:]
    code = ((payload or {}).get("error") or {}).get("code") if isinstance(payload, dict) else None
    done = status != 200 and code == expected_code and after == before
    record["summary"] = {"ma_kich_ban": name, "http": status, "ma_loi": code,
                         "ma_loi_mong_doi": expected_code,
                         "request_lab_nhan_them": after - before, "hoan_thanh": done}
    return record


def cmdi_cancel(lab_log: Path) -> dict:
    name = "C-CMD-cancel"
    record = {"ma_ca": name, "started_at": harness.now(), "notes": [], "lab_requests": [],
              "backend_calls": []}
    ctx = harness.Context(record)
    case = {"cong": "9003", "tuyen": "/vulnerable/blind/query?storeId=item42",
            "headers": json.dumps({"Cookie": "ci_lab=authorized"}), "body": "",
            "phuong_thuc": "GET"}
    transaction = harness.capture(ctx, case)
    before = lab_hits(lab_log, "/vulnerable/blind/query")
    _, plan = ctx.call("POST", "command-injection/active/plan",
                       {"request": transaction["request"], "response": transaction["response"]})
    _, run = ctx.call("POST", "command-injection/active/runs", {
        "plan_id": plan["plan_id"], "candidate_id": plan["candidates"][0]["candidate_id"],
        "user_confirmed": True})
    # Chờ tới khi lượt chạy đã gửi ít nhất một request rồi mới hủy, như người dùng bấm
    # Cancel Active khi thấy bảng request bắt đầu có dòng.
    path = f"command-injection/active/runs/{run['run_id']}"
    for _ in range(200):
        _, current = ctx.call("GET", path, job_header=False)
        if current.get("request_budget_used", 0) >= 1 or current.get("state") not in {
                "QUEUED", "RUNNING"}:
            break
        time.sleep(0.05)
    used_at_cancel = current.get("request_budget_used")
    cancel_status, cancel = ctx.call("POST", path + "/cancel", job_header=False)
    _, final = ctx.poll(path, lambda p: p.get("state") not in {"QUEUED", "RUNNING"}, 0.25, 60)
    time.sleep(2.5)  # nếu lượt chạy không dừng thật, các request tiếp theo sẽ lộ ra ở log lab
    after = lab_hits(lab_log, "/vulnerable/blind/query")
    ctx.close()
    used = final.get("request_budget_used")
    done = (final.get("state") == "CANCELLED" and isinstance(used, int) and used < 9
            and (after - before - 1) == used)  # trừ 1 request chụp ban đầu của bộ chạy
    record["summary"] = {"ma_kich_ban": name, "cancel_http": cancel_status,
                         "cancel_response": cancel, "so_request_luc_huy": used_at_cancel,
                         "trang_thai_cuoi": final.get("state"), "so_request_cuoi": used,
                         "request_lab_nhan_them_khong_ke_lan_chup": after - before - 1,
                         "ket_qua": (final.get("result") or {}).get("verdict"),
                         "hoan_thanh": done}
    return record


def main() -> None:
    xxe_log, cmdi_log = Path(sys.argv[1]), Path(sys.argv[2])
    lab = "http://127.0.0.1:9006/vulnerable/xml"
    deep = "<a>" * 129 + "x" + "</a>" * 129
    wide = "<r>" + "".join(f"<i>{n}</i>" for n in range(513)) + "</r>"
    doctype = ('<?xml version="1.0"?>\n<!DOCTYPE message [<!ENTITY note "hello">]>\n'
               "<message><text>&note;</text></message>")
    records = [
        xxe_guard("C-XXE-guard-size", lab, "<a>" + "x" * (129 * 1024) + "</a>",
                  "XXE_XML_BODY_REQUIRED", xxe_log),
        xxe_guard("C-XXE-guard-depth", lab, deep, "XXE_XML_TOO_DEEP", xxe_log),
        xxe_guard("C-XXE-guard-nodes", lab, wide, "XXE_TOO_MANY_XML_LOCATIONS", xxe_log),
        xxe_guard("C-XXE-guard-doctype", lab, doctype, "XXE_EXISTING_DTD_UNSUPPORTED", xxe_log),
        # 192.0.2.0/24 là dải TEST-NET-1 (RFC 5737). Backend kiểm tên host trước khi lập kế
        # hoạch và bước lập kế hoạch không mở kết nối nào tới đích.
        xxe_guard("C-XXE-guard-loopback", "http://192.0.2.10/vulnerable/xml",
                  '<?xml version="1.0"?>\n<message><text>hello</text></message>',
                  "XXE_TARGET_NOT_LOOPBACK", xxe_log),
        cmdi_cancel(cmdi_log),
    ]
    out = harness.RAW / f"C_kich_ban_bo_sung_{sys.argv[3]}.jsonl"
    if out.exists():
        raise SystemExit(f"{out.name} đã có; không ghi đè một lượt đã đo")
    with out.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            print(json.dumps(record["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()

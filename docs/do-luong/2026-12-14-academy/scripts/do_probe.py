"""Chạy phép thử chủ động của SQL Injection, NoSQL Injection trên bài thực hành Academy.

    PSW_STATE=<state.json> python do_probe.py <tag> [--che-do mac_dinh|moi_dau_vao]
                                                [--chi key1,key2] [--cheo]

Mỗi bài thực hành cho hai request sạch: request của chức năng được mô tả có lỗi và một
request xem trang sản phẩm. Backend (cổng 8000) nhận từng request qua đúng hai route mà
tiện ích mở rộng gọi: preliminary/inputs rồi family/<họ>/probe.

  mac_dinh      không gửi input_ids, không gửi request_budget: đầu vào và ngân sách do
                dịch vụ tự chọn, như khi người kiểm thử bấm chạy mà không chọn gì.
  moi_dau_vao   mỗi đầu vào thay được một lời gọi riêng, ngân sách mặc định.
  --cheo        chạy thêm phép thử của họ còn lại trên cùng request (ca âm chéo họ).
"""

import argparse
import json
import sys
import time
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import academy  # noqa: E402

API = "http://127.0.0.1:8000/api/v1"
STOCK_XML = (
    '<?xml version="1.0" encoding="UTF-8"?><stockCheck><productId>1</productId>'
    "<storeId>1</storeId></stockCheck>"
)
FAMILIES = ("sql_injection", "nosql_injection")


def first_category(visitor: academy.Visitor) -> str:
    import re

    page, _ = visitor.get("/")
    found = re.search(r'href="(/filter\?category=[^"]+)"', page.text)
    if not found:
        raise RuntimeError("trang chủ không có bộ lọc danh mục")
    return found.group(1).replace("&amp;", "&")


def clean_requests(recipe: str, base: str) -> list[tuple[str, dict]]:
    """(tên, transaction) của các request sạch, theo thứ tự chụp."""
    visitor = academy.Visitor(base)
    out: list[tuple[str, dict]] = []
    if recipe == "category":
        path = first_category(visitor)
        out.append(("bo_loc_danh_muc", visitor.get(path)[1]))
    elif recipe == "tracking":
        visitor.get("/")  # lần đầu để nhận cookie TrackingId và session
        out.append(("trang_chu", visitor.get("/")[1]))
    elif recipe == "login_form_failed":
        out.append(("dang_nhap", visitor.login("administrator", "password")[1]))
    elif recipe == "stock_xml":
        visitor.get("/product?productId=1")
        out.append(
            (
                "kiem_ton_kho",
                visitor.post(
                    "/product/stock",
                    data=STOCK_XML,
                    headers={"Content-Type": "application/xml"},
                )[1],
            )
        )
    elif recipe in {"login_json_wiener", "login_json_carlos_invalid"}:
        visitor.get("/login")
        creds = (
            {"username": "wiener", "password": "peter"}
            if recipe == "login_json_wiener"
            else {"username": "carlos", "password": "invalid"}
        )
        out.append(("dang_nhap", visitor.post("/login", json=creds)[1]))
    elif recipe == "user_lookup":
        visitor.login("wiener", "peter")
        out.append(("tra_cuu_nguoi_dung", visitor.get("/user/lookup?user=wiener")[1]))
    else:
        raise ValueError(recipe)
    out.append(("trang_san_pham", visitor.get("/product?productId=1")[1]))
    return out


def call(path: str, body: dict) -> tuple[int, dict, int]:
    started = time.perf_counter()
    response = requests.post(f"{API}/{path}", json=body, timeout=600)
    elapsed = int((time.perf_counter() - started) * 1000)
    try:
        payload = response.json()
    except ValueError:
        payload = {"raw": response.text[:500]}
    return response.status_code, payload, elapsed


def probe(family: str, transaction: dict, input_ids: list[str] | None) -> dict:
    body = {"transaction": transaction, "user_confirmed": True}
    if input_ids is not None:
        body["input_ids"] = input_ids
    status, payload, elapsed = call(f"family/{family}/probe", body)
    return {
        "family": family,
        "input_ids": input_ids,
        "http": status,
        "elapsed_ms": elapsed,
        "response": payload,
    }


def run_lab(lab: dict, mode: str, cross: bool, paths: dict) -> dict:
    record = {"key": lab["key"], "family": lab["family"], "started_at": academy.now()}
    base = academy.launch(lab["key"], paths[lab["key"]])
    record["instance"] = base
    record["requests"] = []
    for name, transaction in clean_requests(lab["recipe"], base):
        _, surface, _ = call("preliminary/inputs", {"transaction": transaction})
        inputs = surface.get("inputs", [])
        entry = {
            "name": name,
            "transaction": academy.redact(transaction),
            "inputs": [
                {k: i[k] for k in ("input_id", "testable", "suggested", "data_type")}
                for i in inputs
            ],
            "probes": [],
        }
        families = FAMILIES if cross else (lab["family"],)
        for family in families:
            if mode == "mac_dinh":
                entry["probes"].append(probe(family, transaction, None))
            else:
                for item in inputs:
                    if item["testable"]:
                        entry["probes"].append(
                            probe(family, transaction, [item["input_id"]])
                        )
        record["requests"].append(entry)
    record["finished_at"] = academy.now()
    return record


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    parser.add_argument("--che-do", default="mac_dinh", choices=("mac_dinh", "moi_dau_vao"))
    parser.add_argument("--chi", default="")
    parser.add_argument("--cheo", action="store_true")
    args = parser.parse_args()
    cases = json.loads((academy.CASES / "probe_cases.json").read_text(encoding="utf-8"))
    paths = json.loads((academy.CASES / "labs.json").read_text(encoding="utf-8"))
    only = {key for key in args.chi.split(",") if key}
    out_dir = academy.RAW / f"probe_{args.tag}"
    out_dir.mkdir(parents=True, exist_ok=True)
    for lab in cases["labs"]:
        if only and lab["key"] not in only:
            continue
        target = out_dir / f"{lab['key']}.json"
        if target.exists():
            print(f"[{lab['key']}] đã có, bỏ qua", flush=True)
            continue
        try:
            record = run_lab(lab, args.che_do, args.cheo, paths)
        except Exception as exc:  # noqa: BLE001 - ghi lỗi hạ tầng, không dừng cả lượt
            record = {"key": lab["key"], "family": lab["family"], "error": repr(exc)}
        record["mode"] = args.che_do
        target.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[{lab['key']}] {summary_line(record)}", flush=True)


def summary_line(record: dict) -> str:
    if "error" in record:
        return "LỖI " + record["error"][:200]
    parts = []
    for entry in record["requests"]:
        for item in entry["probes"]:
            response = item["response"]
            findings = response.get("findings", []) if item["http"] == 200 else []
            used = (response.get("probe") or {}).get("requests_used")
            tested = [
                (i["input_id"], i["reaction"])
                for i in (response.get("probe") or {}).get("inputs", [])
            ]
            parts.append(
                f"{entry['name']}/{item['family'][:5]} http={item['http']} req={used} "
                f"findings={[f['weakness'][:40] for f in findings]} {tested}"
            )
    return " || ".join(parts)


if __name__ == "__main__":
    main()

"""Mục F: quét chủ động bằng ZAP trên đúng bộ ca của mục B, theo cases/F_zap_quy_tac.md.

Trước khi chạy: mọi lab của mục B đang bật (start_labs.sh không nêu cổng) và ZAP chạy daemon:

    zaproxy -daemon -silent -host 127.0.0.1 -port 8090 -dir <thư mục tạm> -config api.disablekey=true

    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/f_zap.py [họ ...]
    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/f_zap.py tag=<tag> ca=<mã ca> [ca=<mã ca> ...]

Dạng thứ hai quét lại riêng những ca mà lượt chính gặp lỗi của công cụ (cột `loi`), ghi ra
raw/F_zap_<tag>.{jsonl,csv}. Lượt chính không bị ghi đè.

Không dùng Backend của hệ thống. ZAP chỉ được trỏ vào URL loopback của từng ca.
"""

import csv
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import harness  # noqa: E402

ZAP = "http://127.0.0.1:8090"
SCAN_LIMIT_S = 300
CWE = {
    "sql_injection": {89},
    "xss": {79},
    "ssti": {94, 1336, 74},
    "os_command_injection": {78},
    "xxe": {611},
    "authentication_logic": {287, 306, 697, 843},
    "jwt_oauth": {345, 347, 601},
    "authorization_logic": {639, 284, 285},
    "context_access_control": {841, 284, 285, 425},
}
COLUMNS = ["ma_ca", "ho", "cong", "tuyen", "nhan", "mau", "zap_phat_hien", "alert_khop",
           "alert_khac", "so_request_zap", "thoi_gian_s", "loi"]


def zap(path: str, **params) -> dict:
    response = httpx.get(f"{ZAP}/JSON/{path}/", params=params, timeout=60.0)
    response.raise_for_status()
    return response.json()


def scan_case(case: dict) -> tuple[dict, dict]:
    record = {"ma_ca": case["ma_ca"], "started_at": harness.now(), "notes": [],
              "lab_requests": [], "backend_calls": []}
    ctx = harness.Context(record)
    row = {key: case[key] for key in ("ma_ca", "ho", "cong", "tuyen", "nhan", "mau")}
    started = time.perf_counter()
    try:
        harness.common_prepare(ctx, case)
        base = f"http://127.0.0.1:{case['cong']}"
        url = base + harness.fill(case["tuyen"], ctx.values)
        headers = {k: harness.fill(v, ctx.values)
                   for k, v in json.loads(case["headers"]).items()}
        body = harness.fill(case["body"], ctx.values)
        zap("alert/action/deleteAllAlerts")
        with httpx.Client(proxy=ZAP, follow_redirects=False, timeout=30.0) as through:
            seen = through.request(case["phuong_thuc"], harness.loopback(url), headers=headers,
                                   content=body or None)
        record["benign_status"] = seen.status_code
        # ZAP đưa request vào cây Sites không đồng bộ. Ở request đầu tiên sau khi ZAP khởi động,
        # lời gọi scan tới trước và bị từ chối với url_not_found (ca B-XSS-P01 của lượt chính).
        for _ in range(50):
            if zap("core/view/urls", baseurl=base)["urls"]:
                break
            time.sleep(0.2)
        params = {"url": url, "recurse": "false", "inScopeOnly": "false",
                  "method": case["phuong_thuc"]}
        if body:
            params["postData"] = body
        scan_id = zap("ascan/action/scan", **params)["scan"]
        deadline = time.monotonic() + SCAN_LIMIT_S
        while int(zap("ascan/view/status", scanId=scan_id)["status"]) < 100:
            if time.monotonic() > deadline:
                zap("ascan/action/stop", scanId=scan_id)
                record["notes"].append({"text": f"dừng quét sau {SCAN_LIMIT_S} giây"})
                break
            time.sleep(1.0)
        sent = len(zap("ascan/view/messagesIds", scanId=scan_id).get("messagesIds", []))
        path = urlsplit(url).path
        alerts = [a for a in zap("alert/view/alerts", baseurl=base, start="0",
                                 count="500")["alerts"]
                  if urlsplit(a.get("url", "")).path == path]
        wanted = CWE[case["ho"]]
        kept = [{k: a.get(k) for k in ("name", "cweid", "risk", "confidence", "pluginId",
                                      "param", "method")} | {"attack": (a.get("attack") or "")[:200]}
                for a in alerts]
        matched = [a for a in kept
                   if int(a["cweid"] or -1) in wanted
                   and a["risk"] in {"Low", "Medium", "High"}
                   and a["confidence"] != "False Positive"]
        record["alerts"] = kept
        row.update({
            "zap_phat_hien": int(bool(matched)),
            "alert_khop": "; ".join(sorted({f"{a['name']} (CWE-{a['cweid']}, {a['risk']})"
                                            for a in matched})),
            "alert_khac": "; ".join(sorted({f"{a['name']} (CWE-{a['cweid']})"
                                            for a in kept if a not in matched})),
            "so_request_zap": sent, "loi": "",
        })
    except Exception as exc:  # một ca lỗi là một ca không đo được, ghi nguyên văn
        row.update({"zap_phat_hien": "", "alert_khop": "", "alert_khac": "",
                    "so_request_zap": "", "loi": f"{type(exc).__name__}: {exc}"[:200]})
    finally:
        ctx.close()
    row["thoi_gian_s"] = f"{time.perf_counter() - started:.1f}"
    record["row"] = row
    return row, record


def main() -> None:
    only = {a[3:] for a in sys.argv[1:] if a.startswith("ca=")}
    tags = [a[4:] for a in sys.argv[1:] if a.startswith("tag=")]
    suffix = f"_{tags[0]}" if tags else ""
    if only and not tags:
        raise SystemExit("quét lại từng ca phải có tag=<tag>")
    prefix = next((a[3:] for a in sys.argv[1:] if a.startswith("bo=")), "B")  # bo=F2: bộ F2_<họ>.csv
    families = [a for a in sys.argv[1:] if "=" not in a] or [f for f in CWE if f != "sql_injection"]
    version = zap("core/view/version")["version"]
    jsonl, table = harness.RAW / f"F_zap{suffix}.jsonl", harness.RAW / f"F_zap{suffix}.csv"
    if jsonl.exists():
        raise SystemExit(f"{jsonl.name} đã có; không ghi đè một lượt đã đo")
    with jsonl.open("w", encoding="utf-8") as raw, table.open("w", encoding="utf-8",
                                                               newline="") as out:
        raw.write(json.dumps({"zap_version": version, "started_at": harness.now()}) + "\n")
        writer = csv.DictWriter(out, fieldnames=COLUMNS)
        writer.writeheader()
        for family in families:
            with (harness.CASES / f"{prefix}_{family}.csv").open(encoding="utf-8", newline="") as f:
                cases = list(csv.DictReader(f))
            for case in cases:
                if only and case["ma_ca"] not in only:
                    continue
                row, record = scan_case(case)
                raw.write(json.dumps(record, ensure_ascii=False) + "\n")
                raw.flush()
                writer.writerow(row)
                out.flush()
                print(f"{row['ma_ca']:<28} {row['nhan']:<6} zap={row['zap_phat_hien']} "
                      f"req={row['so_request_zap']} {row['thoi_gian_s']}s "
                      f"{row['alert_khop'][:70]} {row['loi'][:60]}", flush=True)


if __name__ == "__main__":
    main()

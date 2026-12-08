"""Bộ chạy mục B: đưa từng ca có nhãn qua Backend đúng như Extension Burp gọi.

Từ thư mục gốc repo, sau khi Backend (cổng 8000, không biến môi trường), Ollama và lab đã chạy:

    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/harness.py --family xss --tag lan1

Mỗi ca:
  1. chuẩn bị lab theo cột `chuan_bi` (đặt lại trạng thái, lấy token mẫu, tạo tài khoản);
  2. gửi request BÌNH THƯỜNG của ca tới lab và chụp response (việc Burp Proxy làm);
  3. gọi `POST /api/v1/triage` rồi `POST /api/v1/preliminary/inputs` như Extension tự gọi;
  4. chạy chuỗi lời gọi của họ (adapter) với mọi lựa chọn mặc định của giao diện.

Bộ chạy không đọc cột `nhan` khi gọi adapter: nhãn chỉ được ghép vào dòng kết quả sau khi
adapter trả về. Mọi lời gọi Backend và mọi request tới lab do bộ chạy gửi đều được ghi
nguyên văn vào raw/B_<họ>_<tag>.jsonl.
"""

import argparse
import csv
import importlib
import json
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import httpx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CASES = ROOT / "cases"
RAW = ROOT / "raw"
TZ = timezone(timedelta(hours=7))
BACKEND = "http://127.0.0.1:8000"
API = BACKEND + "/api/v1/"
# Extension: AI_REQUEST_TIMEOUT_SECONDS mặc định 150 (config/ExtensionConfig.java).
BACKEND_TIMEOUT = 150.0
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
RESULT_COLUMNS = [
    "ma_ca", "ho", "lab", "cong", "tuyen", "nhan", "mau", "ket_luan_goc", "nhan_ui",
    "duong_chat", "duong_long", "confidence", "so_request", "thoi_gian_s", "goi_y_triage",
    "loi", "log",
]


def now() -> str:
    return datetime.now(TZ).isoformat(timespec="seconds")


def loopback(url: str) -> str:
    """Chặn mọi request ra ngoài máy này (nguyên tắc 4 của đợt đo)."""
    host = urlsplit(url).hostname
    if host not in LOOPBACK:
        raise ValueError(f"không gửi request tới host ngoài loopback: {host}")
    return url


class Context:
    """Những gì một adapter được dùng. Mọi lời gọi đi qua đây để được ghi log."""

    def __init__(self, record: dict):
        self.record = record
        self.job_id = str(uuid.uuid4())
        self.http = httpx.Client(follow_redirects=False, timeout=BACKEND_TIMEOUT)
        self.triage: dict | None = None
        self.values: dict[str, str] = {}

    def close(self) -> None:
        self.http.close()

    def note(self, text: str) -> None:
        self.record["notes"].append({"at": now(), "text": text})

    def lab(self, method: str, url: str, headers: dict | None = None,
            body: str | bytes | None = None, purpose: str = "chuan_bi") -> httpx.Response:
        """Một request tới lab (chuẩn bị hoặc chụp). Không dùng cho payload tấn công."""
        send_headers = {"Accept-Encoding": "identity"}
        send_headers.update(headers or {})
        started = time.perf_counter()
        response = self.http.request(method, loopback(url), headers=send_headers,
                                     content=body if body else None, timeout=30.0)
        elapsed = int((time.perf_counter() - started) * 1000)
        self.record["lab_requests"].append({
            "at": now(), "purpose": purpose, "method": method, "url": url,
            "headers": send_headers, "body": body if isinstance(body, str) else None,
            "status_code": response.status_code, "response_headers": dict(response.headers),
            "response_body": response.text[:20000], "elapsed_ms": elapsed,
        })
        return response

    def call(self, method: str, path: str, body: dict | None = None,
             job_header: bool = True, timeout: float = BACKEND_TIMEOUT) -> tuple[int, dict]:
        """Một lời gọi Backend, cùng header và timeout với Extension."""
        headers = {}
        if method == "POST":
            headers["Content-Type"] = "application/json"
            if job_header:
                headers["X-Infinite-Monkey-Job-Id"] = self.job_id
        started = time.perf_counter()
        try:
            response = self.http.request(method, API + path.lstrip("/"), headers=headers,
                                         content=json.dumps(body) if body is not None else None,
                                         timeout=timeout)
            status = response.status_code
            try:
                payload = response.json()
            except ValueError:
                payload = {"_raw": response.text[:4000]}
        except httpx.HTTPError as exc:
            status, payload = 0, {"_transport_error": type(exc).__name__, "_detail": str(exc)}
        elapsed = int((time.perf_counter() - started) * 1000)
        calls = self.record["backend_calls"]
        last = calls[-1] if calls else None
        if (method == "GET" and last and last["method"] == "GET" and last["path"] == path
                and last["status_code"] == status and last["response"] == payload):
            # Lần hỏi lại trả đúng nội dung lần trước: chỉ đếm, không chép lại vào log.
            last["lap_lai"] = last.get("lap_lai", 0) + 1
        else:
            calls.append({
                "at": now(), "method": method, "path": path, "request": body,
                "status_code": status, "response": payload, "elapsed_ms": elapsed,
            })
        return status, payload

    def poll(self, path: str, done, interval: float, limit_s: float = 600.0) -> tuple[int, dict]:
        """Hỏi lại như Extension (GET không kèm job id) tới khi `done(payload)` đúng."""
        deadline = time.monotonic() + limit_s
        failures = 0
        while True:
            status, payload = self.call("GET", path, job_header=False)
            if status == 200 and done(payload):
                return status, payload
            failures = failures + 1 if status != 200 else 0
            # Vòng hỏi của XSS và SSTI dừng sau bốn lần thất bại liên tiếp; họ nào Extension
            # xử lý khác (Command Injection dừng ngay ở lần đầu) thì adapter tự viết vòng hỏi.
            if failures >= 4 or time.monotonic() > deadline:
                return status, payload
            time.sleep(interval)


OLLAMA_GENERATE = "http://127.0.0.1:11434/api/generate"
MODEL_PING = {"model": "qwen3.5:2b", "prompt": "ok", "stream": False, "think": False,
              "options": {"num_predict": 1, "num_ctx": 4096, "temperature": 0}}


def ensure_model(record: dict) -> None:
    """Chờ mô hình sẵn sàng trước mỗi ca, như người dùng kiểm tra Ollama trước khi bấm.

    Máy đo có 2,9 GB RAM và nhân Linux đã nhiều lần diệt tiến trình mô hình vì hết bộ nhớ.
    Không có bước này, mọi ca sau lần diệt đó trả MODEL_UNAVAILABLE trong 0,1 giây và phép
    đo ghi lại sự cố của máy thay vì hành vi của hệ thống. Bước này không gọi Backend, không
    gửi gì tới lab và không tính vào thời gian của ca.
    """
    for attempt in range(1, 7):
        try:
            if httpx.post(OLLAMA_GENERATE, json=MODEL_PING, timeout=180.0).status_code == 200:
                if attempt > 1:
                    record["notes"].append({"at": now(), "text":
                                            f"mô hình chỉ sẵn sàng ở lần gọi thử thứ {attempt}"})
                return
        except httpx.HTTPError:
            pass
        time.sleep(10)
    record["notes"].append({"at": now(), "text": "mô hình không sẵn sàng sau 6 lần gọi thử"})


def fill(text: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


def parameters_like_burp(method: str, url: str, headers: dict, body: str) -> dict:
    """Xấp xỉ `request.parameters()` của Burp: tham số URL, thân form/JSON phẳng, cookie."""
    found: dict[str, str] = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    if body and "x-www-form-urlencoded" in content_type:
        found.update(parse_qsl(body, keep_blank_values=True))
    elif body and "json" in content_type:
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            for key, value in parsed.items():
                if not isinstance(value, (dict, list)):
                    found[key] = value if isinstance(value, str) else json.dumps(value)
    cookie = next((v for k, v in headers.items() if k.lower() == "cookie"), "")
    for part in cookie.split(";"):
        if "=" in part:
            name, value = part.strip().split("=", 1)
            found[name] = value
    return found


def capture(ctx: Context, case: dict) -> dict:
    """Gửi request bình thường của ca và dựng HttpTransaction như HttpTransactionExtractor."""
    base = f"http://127.0.0.1:{case['cong']}"
    url = base + fill(case["tuyen"], ctx.values)
    case_headers = {k: fill(v, ctx.values) for k, v in json.loads(case["headers"]).items()}
    body = fill(case["body"], ctx.values)
    headers = {"Host": f"127.0.0.1:{case['cong']}"}
    headers.update(case_headers)
    if body:
        headers["Content-Length"] = str(len(body.encode("utf-8")))
    sent_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    started = time.perf_counter()
    response = ctx.lab(case["phuong_thuc"], url, headers=case_headers, body=body,
                       purpose="chup_request_binh_thuong")
    elapsed = int((time.perf_counter() - started) * 1000)
    response_entries = [{"name": k, "value": v} for k, v in response.headers.multi_items()]
    return {
        "request": {
            "method": case["phuong_thuc"],
            "url": url,
            "headers": headers,
            "header_entries": [{"name": k, "value": v} for k, v in headers.items()],
            "body": body,
            "parameters": parameters_like_burp(case["phuong_thuc"], url, headers, body),
        },
        "response": {
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "header_entries": response_entries,
            "body": response.text,
            "response_time_ms": elapsed,
            "time_to_first_byte_ms": None,
            "request_sent_at": sent_at,
            "response_time_source": "captured_http_history",
        },
    }


def common_prepare(ctx: Context, case: dict) -> None:
    """Các bước chuẩn bị dùng chung giữa các họ; bước riêng do adapter xử lý."""
    for step in filter(None, case["chuan_bi"].split(";")):
        if step == "reset":
            ctx.lab("POST", "http://127.0.0.1:9007/reset")
        elif step.startswith("jwt:"):
            tokens = ctx.lab("GET", "http://127.0.0.1:9007/tokens/demo").json()
            ctx.values.update({k: v for k, v in tokens.items() if isinstance(v, str)})
        elif step == "auth:php-reset":
            ctx.lab("POST", "http://127.0.0.1:9010/php/lab/reset")
        elif step == "auth:php-register-empty":
            ctx.lab("POST", "http://127.0.0.1:9010/php/register",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body="username=shop-empty&password=")
        elif step == "auth:go-reset":
            ctx.lab("POST", "http://127.0.0.1:9010/go/lab/reset")
        elif step == "auth:core-reset":
            ctx.lab("POST", "http://127.0.0.1:9010/lab/reset")
        elif step == "auth:core-login-alice":
            login = ctx.lab("POST", "http://127.0.0.1:9010/login",
                            headers={"Content-Type": "application/x-www-form-urlencoded",
                                     "Accept": "text/plain"},
                            body="username=alice&password=Password123")
            cookie = login.headers.get("set-cookie", "")
            ctx.values["auth_session"] = cookie.split("session=", 1)[-1].split(";", 1)[0]
        else:
            raise ValueError(f"bước chuẩn bị không biết: {step}")


def run_case(adapter, case: dict, log_name: str) -> tuple[dict, dict]:
    record = {"ma_ca": case["ma_ca"], "started_at": now(), "notes": [],
              "lab_requests": [], "backend_calls": []}
    ctx = Context(record)
    outcome: dict = {}
    started = time.perf_counter()
    try:
        ensure_model(record)
        if hasattr(adapter, "before_case"):
            adapter.before_case(ctx, case)
        common_prepare(ctx, case)
        transaction = capture(ctx, case)
        record["transaction"] = transaction
        started = time.perf_counter()
        status, triage = ctx.call("POST", "triage", transaction)
        ctx.triage = triage if status == 200 else None
        ctx.call("POST", "preliminary/inputs", {"transaction": transaction})
        # Adapter không nhận nhãn: chỉ nhận những gì Extension có.
        visible = {"ho": case["ho"]}
        outcome = adapter.run(ctx, visible, transaction) or {}
    except Exception as exc:  # ghi lại, không che: một ca lỗi là một ca không đo được
        outcome = {"ket_luan_goc": "", "nhan_ui": "Failed", "loi": f"{type(exc).__name__}: {exc}"}
    finally:
        ctx.close()
    elapsed = time.perf_counter() - started
    record["finished_at"] = now()
    record["outcome"] = outcome
    suggested = ""
    if ctx.triage:
        suggested = (ctx.triage.get("bug_boundary") or {}).get("suggested_family") or ""
    ui = outcome.get("nhan_ui", "Failed")
    row = {
        "ma_ca": case["ma_ca"], "ho": case["ho"], "lab": case["lab"], "cong": case["cong"],
        "tuyen": case["tuyen"], "nhan": case["nhan"], "mau": case["mau"],
        "ket_luan_goc": outcome.get("ket_luan_goc", ""), "nhan_ui": ui,
        "duong_chat": int(ui == "Confirmed"),
        "duong_long": int(ui in {"Confirmed", "Needs verification", "Potential finding"}),
        "confidence": outcome.get("confidence", ""),
        "so_request": outcome.get("so_request", ""),
        "thoi_gian_s": f"{elapsed:.1f}", "goi_y_triage": suggested,
        "loi": outcome.get("loi", "") or "", "log": log_name,
    }
    return row, record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--family", required=True)
    parser.add_argument("--tag", required=True, help="tên lượt chạy, ví dụ lan1")
    parser.add_argument("--only", nargs="*", help="chỉ chạy các mã ca này (kiểm bộ chạy)")
    parser.add_argument("--set", default="B", help="tiền tố của bộ ca: B (mặc định) hoặc F2")
    args = parser.parse_args()

    sys.path.insert(0, str(HERE))
    adapter = importlib.import_module(f"adapters.{args.family}")
    with (CASES / f"{args.set}_{args.family}.csv").open(encoding="utf-8", newline="") as handle:
        cases = list(csv.DictReader(handle))
    if args.only:
        cases = [c for c in cases if c["ma_ca"] in set(args.only)]
    RAW.mkdir(exist_ok=True)
    jsonl = RAW / f"{args.set}_{args.family}_{args.tag}.jsonl"
    table = RAW / f"{args.set}_{args.family}_{args.tag}.csv"
    if jsonl.exists() or table.exists():
        parser.error(f"{jsonl.name} đã có; đặt --tag khác, không ghi đè một lượt đã đo")
    with jsonl.open("w", encoding="utf-8") as raw, table.open(
            "w", encoding="utf-8", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=RESULT_COLUMNS)
        writer.writeheader()
        for case in cases:
            row, record = run_case(adapter, case, jsonl.name)
            raw.write(json.dumps(record, ensure_ascii=False) + "\n")
            raw.flush()
            writer.writerow(row)
            out.flush()
            print(f"{row['ma_ca']:<28} {row['nhan']:<6} -> {row['nhan_ui']:<18} "
                  f"{row['ket_luan_goc'][:40]:<40} req={row['so_request']} "
                  f"{row['thoi_gian_s']}s {row['loi'][:60]}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

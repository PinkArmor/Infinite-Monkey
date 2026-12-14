"""Mở bài thực hành của PortSwigger Web Security Academy và chụp request sạch.

Phiên đăng nhập portswigger.net đọc từ tệp storage state của Playwright, đường dẫn đặt ở
biến môi trường PSW_STATE (tệp nằm ngoài repo). Instance của bài thực hành nhận request
bằng HTTP thường, không cần phiên portswigger.net.
"""

import json
import os
import re
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RAW = ROOT / "raw"
CASES = ROOT / "cases"
INSTANCES = RAW / "instances.json"
ACADEMY = "https://portswigger.net"
UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/150.0.0.0 Safari/537.36"
)
NAV = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-User": "?1",
}


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _instances() -> dict:
    return json.loads(INSTANCES.read_text(encoding="utf-8")) if INSTANCES.exists() else {}


def _academy_session() -> requests.Session:
    state = json.loads(Path(os.environ["PSW_STATE"]).read_text(encoding="utf-8"))
    session = requests.Session()
    session.headers.update({"User-Agent": UA, **NAV})
    for cookie in state["cookies"]:
        if "portswigger.net" in cookie["domain"]:
            session.cookies.set(
                cookie["name"],
                cookie["value"],
                domain=cookie["domain"].lstrip("."),
                path=cookie.get("path", "/"),
            )
    return session


def alive(base: str) -> bool:
    try:
        response = requests.get(base + "/", timeout=20, headers={"User-Agent": UA})
    except requests.RequestException:
        return False
    return response.status_code == 200 and "academyLabHeader" in response.text


def launch(key: str, lab_path: str) -> str:
    """URL gốc của instance đang chạy; mở instance mới khi chưa có hoặc đã hết hạn."""
    known = _instances().get(key, {}).get("url")
    if known and alive(known):
        return known
    session = _academy_session()
    page = session.get(ACADEMY + lab_path, timeout=60)
    page.raise_for_status()
    found = re.search(r'widget-lab-id="([0-9A-Fa-f]{64})"', page.text)
    if not found:
        raise RuntimeError(f"không thấy lab id trên {lab_path} (phiên đăng nhập hết hạn?)")
    url = (
        f"{ACADEMY}/academy/labs/launch/{found.group(1).lower()}"
        f"?referrer={quote(lab_path, safe='')}"
    )
    for attempt in range(4):
        response = session.get(
            url,
            allow_redirects=False,
            timeout=90,
            headers={"Referer": ACADEMY + lab_path},
        )
        target = response.headers.get("Location", "")
        if response.status_code == 302 and "web-security-academy.net" in target:
            base = f"https://{urlsplit(target).netloc}"
            for _ in range(20):
                if alive(base):
                    break
                time.sleep(3)
            data = _instances()
            data[key] = {"url": base, "at": now()}
            RAW.mkdir(exist_ok=True)
            INSTANCES.write_text(json.dumps(data, indent=1), encoding="utf-8")
            return base
        time.sleep(10 * (attempt + 1))
    raise RuntimeError(f"không mở được {key}: HTTP {response.status_code}")


class Visitor:
    """Một phiên duyệt bài thực hành; mỗi lời gọi trả về response và transaction v0.0."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": UA,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Encoding": "identity",
            }
        )

    def send(self, method: str, path: str, **kwargs):
        kwargs.setdefault("timeout", 40)
        kwargs.setdefault("allow_redirects", False)
        started = time.perf_counter()
        response = self.session.request(method, self.base + path, **kwargs)
        elapsed = int((time.perf_counter() - started) * 1000)
        return response, to_transaction(response, elapsed)

    def get(self, path: str, **kwargs):
        return self.send("GET", path, **kwargs)

    def post(self, path: str, **kwargs):
        return self.send("POST", path, **kwargs)

    def csrf(self, path: str) -> str | None:
        page, _ = self.get(path)
        found = re.search(r'name="csrf"[^>]*value="([^"]+)"', page.text)
        return found.group(1) if found else None

    def login(self, username: str, password: str, path: str = "/login"):
        data = {"username": username, "password": password}
        token = self.csrf(path)
        if token:
            data = {"csrf": token, **data}
        return self.post(path, data=data)

    def solved(self) -> bool:
        page, _ = self.get("/")
        return "is-solved" in page.text


def to_transaction(response, elapsed_ms: int | None = None) -> dict:
    request = response.request
    body = request.body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    headers = {key: value for key, value in request.headers.items()}
    headers.setdefault("Host", urlsplit(request.url).netloc)
    out = {
        "request": {
            "method": request.method,
            "url": request.url,
            "headers": headers,
            "body": body or None,
        },
        "response": {
            "status_code": response.status_code,
            "headers": {key: value for key, value in response.headers.items()},
            "body": response.text,
        },
    }
    if elapsed_ms is not None:
        out["response"]["response_time_ms"] = elapsed_ms
    return out


SECRET_COOKIE = re.compile(r"(session|csrf)=[^;]+", re.IGNORECASE)


def redact(transaction: dict) -> dict:
    """Bản lưu vào raw/: bỏ thân response, che cookie phiên và token csrf."""
    request = dict(transaction["request"])
    request["headers"] = {
        key: SECRET_COOKIE.sub(r"\1=[che]", value) if key.lower() == "cookie" else value
        for key, value in request["headers"].items()
    }
    if request.get("body"):
        request["body"] = re.sub(r"(csrf=)[^&]+", r"\1[che]", request["body"])
    response = transaction["response"]
    return {
        "request": request,
        "response": {
            "status_code": response["status_code"],
            "length": len(response.get("body") or ""),
            "location": response["headers"].get("Location"),
        },
    }

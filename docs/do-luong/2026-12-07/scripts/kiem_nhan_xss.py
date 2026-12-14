"""Kiểm nhãn của bộ ca XSS bằng trình duyệt, KHÔNG qua Backend của hệ thống.

Với mỗi tuyến trong cases/B_xss.csv, thử sáu payload kinh điển trong Chromium không giao
diện và ghi lại payload nào làm bật hộp thoại. Nhãn "duong" phải có ít nhất một payload
bật hộp thoại; nhãn "am" không được có payload nào. Kết quả ghi ra
cases/B_xss_kiem_nhan.txt và được commit cùng bộ ca, trước khi đo hệ thống.

    .venv/bin/python docs/do-luong/2026-12-07/scripts/kiem_nhan_xss.py
"""

import csv
import html
import json
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    '"><script>alert(1)</script>',
    "';alert(1);//",
    "</script><script>alert(1)</script>",
]


def fires(page, case: dict, payload: str) -> bool:
    seen = []
    handler = lambda dialog: (seen.append(dialog.message), dialog.dismiss())  # noqa: E731
    page.on("dialog", handler)
    base = f"http://127.0.0.1:{case['cong']}"
    split = urlsplit(case["tuyen"])
    try:
        if case["phuong_thuc"] == "GET":
            name = parse_qsl(split.query, keep_blank_values=True)[0][0]
            page.goto(f"{base}{split.path}?{urlencode({name: payload})}", wait_until="load")
        else:
            name = parse_qsl(case["body"], keep_blank_values=True)[0][0]
            page.set_content(
                f'<form method="post" action="{base}{split.path}">'
                f'<input name="{name}" value="{html.escape(payload, quote=True)}"></form>')
            with page.expect_navigation(wait_until="load"):
                page.evaluate("document.forms[0].submit()")
        page.wait_for_timeout(300)
    finally:
        page.remove_listener("dialog", handler)
    return bool(seen)


def main() -> None:
    with (ROOT / "cases" / "B_xss.csv").open(encoding="utf-8", newline="") as handle:
        cases = list(csv.DictReader(handle))
    lines, mismatches = [], 0
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        for case in cases:
            hits = [p for p in PAYLOADS if fires(page, case, p)]
            expected = case["nhan"] == "duong"
            ok = bool(hits) == expected
            mismatches += not ok
            lines.append(f"{case['ma_ca']}\t{case['nhan']}\t:{case['cong']}{case['tuyen']}\t"
                         f"{'KHOP' if ok else 'LECH'}\thop_thoai={json.dumps(hits)}")
        browser.close()
    lines.append(f"so_ca={len(cases)} lech={mismatches}")
    (ROOT / "cases" / "B_xss_kiem_nhan.txt").write_text("\n".join(lines) + "\n", "utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

"""Nhập các capture của vòng ba thành ca `dataset=juice_shop`, theo cases/E_vong3_ca.csv.

Chỉ gọi `python -m app.evaluation.import_capture`, như import2.py của vòng hai. JWT, hash mật
khẩu và mật khẩu rõ được thay bằng chuỗi giả cùng độ dài trước khi ghi vào fixture.

    .venv/bin/python docs/do-luong/2026-12-07/scripts/e_vong3_nhap.py
"""

import csv
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[2]
CAPTURES = ROOT / "raw" / "E_vong3" / "captures"
REDACTION = ROOT / "raw" / "E_vong3" / "redaction"
CASES_DIR = REPO / "backend" / "tests" / "fixtures" / "cases"
PYTHON = REPO / ".venv" / "bin" / "python"
TZ = timezone(timedelta(hours=7))
REFERENCE = "https://github.com/juice-shop/juice-shop/blob/master/data/static/challenges.yml"
COLLECTOR = "Đặng Đức Tài (thu bằng Claude Code)"
PATTERNS = [
    re.compile(r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
    re.compile(r'"password":\s*"([a-f0-9]{16,})"'),
]
PLAIN = re.compile(r"R3-(?:Moi-[a-z-]+-2026!|Pwd-12345!)")


def dummy(value: str, tag: str) -> str:
    return (tag * (len(value) // len(tag) + 1))[: len(value)]


def secrets_in(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for pattern in PATTERNS:
        for value in pattern.findall(text):
            found.setdefault(value, dummy(value, "0REDACTED"))
    for value in PLAIN.findall(text):
        found.setdefault(value, dummy(value, "0SECRET"))
    return found


def main() -> None:
    REDACTION.mkdir(exist_ok=True)
    with (ROOT / "cases" / "E_vong3_ca.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    failures = []
    for row in rows:
        request_file = CAPTURES / f"{row['capture']}.req.txt"
        response_file = CAPTURES / f"{row['capture']}.res.txt"
        out = CASES_DIR / row["ho"] / f"{row['ma_ca']}.json"
        replacements = secrets_in(request_file.read_text("utf-8", "replace")
                                  + response_file.read_text("utf-8", "replace"))
        replace_file = REDACTION / f"{row['ma_ca']}.json"
        replace_file.write_text(json.dumps(replacements, indent=1), "utf-8")
        captured = datetime.fromtimestamp(request_file.stat().st_mtime, TZ).isoformat()
        command = [str(PYTHON), "-m", "app.evaluation.import_capture",
                   "--request", str(request_file), "--response", str(response_file),
                   "--url", row["url"], "--id", row["ma_ca"], "--family", row["ho"],
                   "--label", row["nhan"], "--reference", REFERENCE,
                   "--description", row["mo_ta"], "--dataset", "juice_shop",
                   "--captured-at", captured, "--collected-by", COLLECTOR,
                   "--replacements", str(replace_file), "--out", str(out)]
        for weakness in filter(None, row["weakness_mong_doi"].split(" | ")):
            command += ["--expected", weakness]
        result = subprocess.run(command, cwd=REPO / "backend", capture_output=True, text=True)
        ok = result.returncode == 0
        print(f"  {'OK ' if ok else 'LỖI'} {row['ma_ca']:<14} {row['capture'][:48]:<50} "
              f"{len(replacements)} giá trị che")
        if not ok:
            failures.append((row["ma_ca"], (result.stdout + result.stderr).strip()[:200]))
    print("thất bại:", len(failures))
    for item in failures:
        print(" ", *item)


if __name__ == "__main__":
    main()

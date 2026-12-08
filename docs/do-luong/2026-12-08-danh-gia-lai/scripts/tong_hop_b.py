"""Tính bảng mục B từ raw/B_<họ>_<tag>.csv theo luật đã chốt ở cases/README.md.

    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/tong_hop_b.py xss=lan1 ssti=lan1 ...

In ra Markdown: bảng chính (luật chặt, tách in-sample và ngoài mẫu), bảng phụ (luật lỏng),
và danh sách ca hệ thống kết luận sai.
"""

import csv
import sys
from pathlib import Path

RAW = Path(__file__).resolve().parents[1] / "raw"
NAMES = {
    "xss": "XSS",
    "ssti": "SSTI",
    "os_command_injection": "OS Command Injection",
    "xxe": "XXE",
    "authentication_logic": "Authentication Logic",
    "jwt_oauth": "JWT và OAuth 2.0",
    "authorization_logic": "Authorization Logic",
    "context_access_control": "Context-Dependent Access Control",
}
HEADER = ("| Họ | Ca | TP | FN | FP | TN | TPR | FPR | Youden | Mẫu |\n"
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")


def num(value) -> str:
    return "--" if value is None else f"{value:.3f}".replace(".", ",")


def count(rows: list[dict], column: str) -> dict:
    c = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    for r in rows:
        positive = r[column] == "1"
        if r["nhan"] == "duong":
            c["tp" if positive else "fn"] += 1
        else:
            c["fp" if positive else "tn"] += 1
    return c


def line(name: str, c: dict, sample: str) -> str:
    tpr = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None
    fpr = c["fp"] / (c["fp"] + c["tn"]) if c["fp"] + c["tn"] else None
    youden = None if tpr is None or fpr is None else tpr - fpr
    return (f"| {name} | {sum(c.values())} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | "
            f"{num(tpr)} | {num(fpr)} | {num(youden)} | {sample} |")


def table(data: dict[str, list[dict]], column: str) -> list[str]:
    out = [HEADER]
    total = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    for family, rows in data.items():
        for sample in ("in-sample", "ngoai-mau"):
            part = [r for r in rows if r["mau"] == sample]
            if part:
                c = count(part, column)
                out.append(line(NAMES[family], c, sample.replace("ngoai-mau", "ngoài mẫu")))
        c = count(rows, column)
        if len({r["mau"] for r in rows}) > 1:
            out.append(line(NAMES[family], c, "gộp, chỉ để đối chiếu"))
        for key in total:
            total[key] += c[key]
    out.append(line("Tổng tám họ" if len(data) == 8 else f"Tổng {len(data)} họ", total,
                    "gộp, chỉ để đối chiếu"))
    return out


def main() -> None:
    data: dict[str, list[dict]] = {}
    for arg in sys.argv[1:]:
        family, tag = arg.split("=")
        with (RAW / f"B_{family}_{tag}.csv").open(encoding="utf-8", newline="") as handle:
            data[family] = list(csv.DictReader(handle))
    print("### Bảng chính: hệ thống dương khi giao diện ghi Confirmed\n")
    print("\n".join(table(data, "duong_chat")))
    print("\n### Bảng phụ: hệ thống dương khi giao diện ghi Confirmed, Needs verification "
          "hoặc Potential finding\n")
    print("\n".join(table(data, "duong_long")))
    print("\n### Các ca hệ thống kết luận sai theo bảng chính\n")
    print("| Ca | Nhãn | Mẫu | Nhãn giao diện | Kết luận gốc | Lỗi |\n|---|---|---|---|---|---|")
    for rows in data.values():
        for r in rows:
            wrong = (r["nhan"] == "duong") != (r["duong_chat"] == "1")
            if wrong:
                print(f"| {r['ma_ca']} | {r['nhan']} | {r['mau']} | {r['nhan_ui']} | "
                      f"{r['ket_luan_goc']} | {r['loi']} |")
    print("\n### Thời gian và số request\n")
    print("| Họ | Thời gian trung bình mỗi ca (s) | Dài nhất (s) | Request trung bình tới đích |"
          "\n|---|---:|---:|---:|")
    for family, rows in data.items():
        times = [float(r["thoi_gian_s"]) for r in rows]
        sent = [int(r["so_request"]) for r in rows if r["so_request"].isdigit()]
        mean_sent = num(sum(sent) / len(sent)) if sent else "--"
        print(f"| {NAMES[family]} | {num(sum(times) / len(times))} | {num(max(times))} | "
              f"{mean_sent} |")


if __name__ == "__main__":
    main()

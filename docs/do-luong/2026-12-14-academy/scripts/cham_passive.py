"""Chấm kết quả phân tích thụ động và chuỗi theo quy tắc ở ke_hoach.md, mục 3.2.

    python cham_passive.py <tag> [<tag> ...]

Đọc raw/passive_<tag>/*.json. Dự đoán của một ca là tập tên weakness của các Finding có CWE.
Ca dương là TP khi tập dự đoán giao với tập mong đợi khác rỗng; ca âm là FP khi tập dự đoán
khác rỗng. Một bài đạt khi có ít nhất một ca dương là TP.
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TITLES = json.loads((ROOT / "cases" / "mo_ta_lab.json").read_text(encoding="utf-8"))
FAMILY_NAMES = {
    "mfa": "MFA/2FA",
    "password_reset": "Account Recovery/Password Reset",
    "vertical_access_control": "Vertical Access Control",
}


def score(tag: str) -> dict:
    rows = []
    for path in sorted((ROOT / "raw" / f"passive_{tag}").glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        row = {"key": record["key"], "family": record["family"], "tp": 0, "fn": 0,
               "fp": 0, "tn": 0, "how": [], "missed": [], "false": []}
        for case in record["ca"]:
            predicted = {f["weakness"] for f in case["findings"]}
            expected = set(case["mong_doi"])
            route = "chuỗi" if case["loai"] == "seq" else "một giao dịch"
            if expected:
                hit = bool(predicted & expected)
                row["tp" if hit else "fn"] += 1
                (row["how"] if hit else row["missed"]).append(
                    f"{case['id']} ({route})"
                )
            else:
                row["fp" if predicted else "tn"] += 1
                if predicted:
                    row["false"].append(f"{case['id']}: {sorted(predicted)}")
        rows.append(row)
    return {"tag": tag, "rows": rows}


def ratio(top: int, bottom: int) -> str:
    return "không xác định" if bottom == 0 else f"{top / bottom:.3f}".replace(".", ",")


def render(result: dict) -> str:
    out = [f"### Lượt `{result['tag']}`", "",
           "| Bài thực hành | Họ | Ca dương | TP | FN | Ca âm | FP | Đạt | Ca được báo đúng "
           "| Ca dương bị sót |", "|---|---|---:|---:|---:|---:|---:|:---:|---|---|"]
    totals = defaultdict(lambda: defaultdict(int))
    for row in result["rows"]:
        title = TITLES[row["key"]]["title"].removeprefix("Lab: ")
        passed = row["tp"] > 0
        out.append(
            f"| {title} | {FAMILY_NAMES[row['family']]} | {row['tp'] + row['fn']} | "
            f"{row['tp']} | {row['fn']} | {row['fp'] + row['tn']} | {row['fp']} | "
            f"{'có' if passed else 'không'} | {'; '.join(row['how']) or '–'} | "
            f"{'; '.join(row['missed']) or '–'} |"
        )
        total = totals[row["family"]]
        for key in ("tp", "fn", "fp", "tn"):
            total[key] += row[key]
        total["labs"] += 1
        total["passed"] += passed
    out += ["", "| Họ | Bài | Bài đạt | Ca dương | TP | FN | Ca âm | FP | TPR | FPR |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    grand = defaultdict(int)
    for family, total in list(totals.items()) + [("all", grand)]:
        if family != "all":
            for key, value in total.items():
                grand[key] += value
        pos, neg = total["tp"] + total["fn"], total["fp"] + total["tn"]
        out.append(
            f"| {FAMILY_NAMES.get(family, 'Cả ba họ')} | {total['labs']} | "
            f"{total['passed']} | {pos} | {total['tp']} | {total['fn']} | {neg} | "
            f"{total['fp']} | {ratio(total['tp'], pos)} | {ratio(total['fp'], neg)} |"
        )
    for row in result["rows"]:
        for item in row["false"]:
            out.append(f"- FP ở {row['key']}: {item}")
    return "\n".join(out)


if __name__ == "__main__":
    for name in sys.argv[1:]:
        print(render(score(name)))
        print()

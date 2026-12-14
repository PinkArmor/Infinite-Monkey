"""Chấm kết quả phép thử chủ động theo quy tắc ở ke_hoach.md, mục 3.1.

    python cham_probe.py <tag> [<tag> ...]

Đọc raw/probe_<tag>/*.json, in bảng Markdown: một dòng một bài, rồi tổng theo họ.
Đơn vị ca là cặp (request, đầu vào). Hệ thống báo dương khi và chỉ khi có Finding mang
`probe.confirmation` và bằng chứng đầu vào của Finding trỏ đúng đầu vào của ca.
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CASES = json.loads((ROOT / "cases" / "probe_cases.json").read_text(encoding="utf-8"))
LABS = {lab["key"]: lab for lab in CASES["labs"]}
TITLES = json.loads((ROOT / "cases" / "mo_ta_lab.json").read_text(encoding="utf-8"))
FAMILY_NAMES = {"sql_injection": "SQL Injection", "nosql_injection": "NoSQL Injection"}


def evidence_locations(input_id: str) -> set[str]:
    """Các cách một Finding ghi vị trí của đầu vào này."""
    location, name, _ = input_id.split(":", 2)
    if location == "form":
        return {f"body.{name}", f"parameter.{name}"}
    if location == "json":
        dotted = name.strip("/").replace("/", ".")
        return {f"json.{dotted}", f"body.{dotted}", f"parameter.{dotted}"}
    return {f"{location}.{name}", f"parameter.{name}"}


def verdicts(probes: list[dict], input_id: str) -> tuple[bool, bool, bool]:
    """(được thử, Confirmed, có Finding chưa xác nhận) của một đầu vào ở một họ."""
    wanted = evidence_locations(input_id)
    tested = confirmed = unconfirmed = False
    for item in probes:
        response = item["response"]
        if item["http"] != 200:
            continue
        probe = response.get("probe") or {}
        if any(i["input_id"] == input_id and i["tested"] for i in probe.get("inputs", [])):
            tested = True
        for finding in response.get("findings", []):
            locations = [e["location"] for e in finding["evidence"]]
            if not wanted & set(locations):
                continue
            if "probe.confirmation" in locations:
                confirmed = True
            else:
                unconfirmed = True
    return tested, confirmed, unconfirmed


def score(tag: str) -> dict:
    rows, cross = [], []
    for path in sorted((ROOT / "raw" / f"probe_{tag}").glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        lab = LABS[record["key"]]
        if "error" in record:
            rows.append({"key": lab["key"], "family": lab["family"], "error": record["error"]})
            continue
        row = {
            "key": lab["key"],
            "family": lab["family"],
            "tp": 0, "fn": 0, "fp": 0, "tn": 0,
            "unconfirmed_pos": 0, "unconfirmed_neg": 0,
            "untested_pos": 0, "requests": 0, "how": [], "false_inputs": [],
        }
        other = {"key": lab["key"], "fp": 0, "tn": 0, "unconfirmed": 0, "false_inputs": []}
        has_cross = False
        for entry in record["requests"]:
            own = [p for p in entry["probes"] if p["family"] == lab["family"]]
            rest = [p for p in entry["probes"] if p["family"] != lab["family"]]
            has_cross = has_cross or bool(rest)
            row["requests"] += sum(
                (p["response"].get("probe") or {}).get("requests_used", 0)
                for p in own if p["http"] == 200
            )
            # Mọi đầu vào được liệt kê là một ca, kể cả đầu vào mà phiên bản đang đo
            # chưa thay được giá trị: mẫu số không đổi giữa các lượt.
            for item in entry["inputs"]:
                input_id = item["input_id"]
                tested, confirmed, unconfirmed = verdicts(own, input_id)
                if input_id in lab["nhan"]:
                    row["tp" if confirmed else "fn"] += 1
                    row["untested_pos"] += not tested
                    row["unconfirmed_pos"] += unconfirmed and not confirmed
                    if confirmed:
                        row["how"].append(reaction(own, input_id))
                else:
                    row["fp" if confirmed else "tn"] += 1
                    row["unconfirmed_neg"] += unconfirmed and not confirmed
                    if confirmed:
                        row["false_inputs"].append(f"{entry['name']}:{input_id}")
                if rest:
                    _, confirmed, unconfirmed = verdicts(rest, input_id)
                    other["fp" if confirmed else "tn"] += 1
                    other["unconfirmed"] += unconfirmed and not confirmed
                    if confirmed:
                        other["false_inputs"].append(f"{entry['name']}:{input_id}")
        rows.append(row)
        if has_cross:
            cross.append(other)
    return {"tag": tag, "rows": rows, "cross": cross}


def reaction(probes: list[dict], input_id: str) -> str:
    for item in probes:
        for i in (item["response"].get("probe") or {}).get("inputs", []):
            if i["input_id"] == input_id and i["reaction"].startswith("Confirmed"):
                return i["reaction"].removeprefix("Confirmed: ")
    return "?"


def ratio(top: int, bottom: int) -> str:
    return "không xác định" if bottom == 0 else f"{top / bottom:.3f}".replace(".", ",")


def render(result: dict) -> str:
    out = [f"### Lượt `{result['tag']}`", ""]
    out += [
        "| Bài thực hành | Họ | Ca dương | TP | FN | Ca âm | FP | Báo, chưa xác nhận "
        "(dương/âm) | Số request | Đạt | Phép đối chứng đạt |",
        "|---|---|---:|---:|---:|---:|---:|---|---:|:---:|---|",
    ]
    totals = defaultdict(lambda: defaultdict(int))
    for row in result["rows"]:
        title = TITLES[row["key"]]["title"].removeprefix("Lab: ")
        if "error" in row:
            out.append(f"| {title} | {FAMILY_NAMES[row['family']]} | lỗi hạ tầng: "
                       f"{row['error'][:60]} |||||||||")
            continue
        passed = row["tp"] > 0
        how = "; ".join(dict.fromkeys(row["how"])) or "–"
        out.append(
            f"| {title} | {FAMILY_NAMES[row['family']]} | {row['tp'] + row['fn']} | "
            f"{row['tp']} | {row['fn']} | {row['fp'] + row['tn']} | {row['fp']} | "
            f"{row['unconfirmed_pos']}/{row['unconfirmed_neg']} | {row['requests']} | "
            f"{'có' if passed else 'không'} | {how} |"
        )
        total = totals[row["family"]]
        for key in ("tp", "fn", "fp", "tn", "unconfirmed_pos", "unconfirmed_neg", "requests"):
            total[key] += row[key]
        total["labs"] += 1
        total["passed"] += passed
    out += ["", "| Họ | Bài | Bài đạt | Độ phủ | Ca dương | TP | FN | Ca âm | FP | TPR | "
            "FPR | Youden |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    grand = defaultdict(int)
    for family, total in list(totals.items()) + [("all", grand)]:
        if family != "all":
            for key, value in total.items():
                grand[key] += value
        pos, neg = total["tp"] + total["fn"], total["fp"] + total["tn"]
        youden = (
            "không xác định" if not pos or not neg
            else f"{total['tp'] / pos - total['fp'] / neg:.3f}".replace(".", ",")
        )
        out.append(
            f"| {FAMILY_NAMES.get(family, 'Cả hai họ')} | {total['labs']} | "
            f"{total['passed']} | {ratio(total['passed'], total['labs'])} | {pos} | "
            f"{total['tp']} | {total['fn']} | {neg} | {total['fp']} | "
            f"{ratio(total['tp'], pos)} | {ratio(total['fp'], neg)} | {youden} |"
        )
    if result["cross"]:
        fp = sum(row["fp"] for row in result["cross"])
        tn = sum(row["tn"] for row in result["cross"])
        unconfirmed = sum(row["unconfirmed"] for row in result["cross"])
        out += ["", f"Ca âm chéo họ (phép thử của họ còn lại trên cùng các request): "
                f"{fp + tn} ca, {fp} ca bị báo Confirmed, {unconfirmed} ca có Finding "
                "chưa xác nhận."]
        for row in result["cross"]:
            if row["false_inputs"]:
                out.append(f"- {row['key']}: {', '.join(row['false_inputs'])}")
    false_inputs = [(r["key"], r["false_inputs"]) for r in result["rows"]
                    if r.get("false_inputs")]
    for key, inputs in false_inputs:
        out.append(f"- FP ở {key}: {', '.join(inputs)}")
    return "\n".join(out)


if __name__ == "__main__":
    for name in sys.argv[1:]:
        print(render(score(name)))
        print()

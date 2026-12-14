"""In các bảng của ket_qua.md từ tệp trong raw/ và cases/, để không con số nào phải gõ tay.

    .venv/bin/python docs/do-luong/2026-12-07/scripts/viet_bang.py
    .venv/bin/python docs/do-luong/2026-12-07/scripts/viet_bang.py <ket_qua.mau.md> <ket_qua.md>
"""

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW, CASES = ROOT / "raw", ROOT / "cases"
NAMES = {
    "xss": "XSS", "ssti": "SSTI", "os_command_injection": "OS Command Injection",
    "xxe": "XXE", "authentication_logic": "Authentication Logic",
    "jwt_oauth": "JWT và OAuth 2.0", "authorization_logic": "Authorization Logic",
    "context_access_control": "Context-Dependent Access Control",
}
BEFORE = {"xss": "lan2", "ssti": "lan1", "os_command_injection": "lan1", "xxe": "lan1",
          "authentication_logic": "lan2", "jwt_oauth": "lan1", "authorization_logic": "lan3",
          "context_access_control": "lan2"}
AFTER = {"xss": "sau1", "ssti": "sau1", "os_command_injection": "sau2", "xxe": "sau1",
         "authentication_logic": "sau1", "jwt_oauth": "sau2", "authorization_logic": "sau1",
         "context_access_control": "sau1"}
HEAD = ("| Họ | Ca | TP | FN | FP | TN | TPR | FPR | Youden | Mẫu |\n"
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")


def num(value, digits=3) -> str:
    return "--" if value is None else f"{value:.{digits}f}".replace(".", ",")


def read(name: str) -> list[dict]:
    with (RAW / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def count(rows, column="duong_chat", positive="1") -> dict:
    c = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    for r in rows:
        hit = str(r[column]) == positive
        if r["nhan"] == "duong":
            c["tp" if hit else "fn"] += 1
        else:
            c["fp" if hit else "tn"] += 1
    return c


def line(name, c, sample) -> str:
    tpr = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None
    fpr = c["fp"] / (c["fp"] + c["tn"]) if c["fp"] + c["tn"] else None
    youden = None if tpr is None or fpr is None else tpr - fpr
    return (f"| {name} | {sum(c.values())} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | "
            f"{num(tpr)} | {num(fpr)} | {num(youden)} | {sample} |")


def table_b(tags: dict, column: str) -> list[str]:
    out = [HEAD]
    totals = {"in-sample": defaultdict(int), "ngoai-mau": defaultdict(int)}
    for family, tag in tags.items():
        rows = read(f"B_{family}_{tag}.csv")
        for sample, label in (("in-sample", "in-sample"), ("ngoai-mau", "ngoài mẫu")):
            part = [r for r in rows if r["mau"] == sample]
            if part:
                c = count(part, column)
                out.append(line(NAMES[family], c, label))
                for key, value in c.items():
                    totals[sample][key] += value
    for sample, label in (("in-sample", "in-sample"), ("ngoai-mau", "ngoài mẫu")):
        c = {k: totals[sample][k] for k in ("tp", "fn", "fp", "tn")}
        out.append(line("Tổng tám họ", c, label))
    return out


def wrong(tags: dict) -> list[str]:
    out = ["| Ca | Lab và tuyến | Nhãn | Mẫu | Nhãn giao diện | Kết luận gốc của Backend | Mã lỗi |",
           "|---|---|---|---|---|---|---|"]
    for family, tag in tags.items():
        for r in read(f"B_{family}_{tag}.csv"):
            if (r["nhan"] == "duong") != (r["duong_chat"] == "1"):
                out.append(f"| {r['ma_ca']} | :{r['cong']}{r['tuyen'][:60]} | {r['nhan']} | "
                           f"{r['mau']} | {r['nhan_ui']} | {r['ket_luan_goc'][:150]} | {r['loi'][:60]} |")
    return out


def timing(tags: dict) -> list[str]:
    out = ["| Họ | Tag | Ca | Thời gian trung bình mỗi ca (s) | Dài nhất (s) | Request trung bình "
           "Backend gửi tới đích |", "|---|---|---:|---:|---:|---:|"]
    for family, tag in tags.items():
        rows = read(f"B_{family}_{tag}.csv")
        times = [float(r["thoi_gian_s"]) for r in rows]
        sent = [int(r["so_request"]) for r in rows if r["so_request"].isdigit()]
        out.append(f"| {NAMES[family]} | {tag} | {len(rows)} | {num(sum(times) / len(times))} | "
                   f"{num(max(times))} | {num(sum(sent) / len(sent)) if sent else '--'} |")
    return out


def labels(tags: dict) -> list[str]:
    out = ["| Họ | Confirmed | Needs verification | Not confirmed | Failed | Khác |",
           "|---|---:|---:|---:|---:|---:|"]
    for family, tag in tags.items():
        c = defaultdict(int)
        for r in read(f"B_{family}_{tag}.csv"):
            c[r["nhan_ui"]] += 1
        known = ("Confirmed", "Needs verification", "Not confirmed", "Failed")
        other = sum(v for k, v in c.items() if k not in known)
        out.append(f"| {NAMES[family]} | " + " | ".join(str(c[k]) for k in known) + f" | {other} |")
    return out


def scenarios() -> list[str]:
    with (CASES / "C_kich_ban.csv").open(encoding="utf-8", newline="") as handle:
        plan = list(csv.DictReader(handle))
    results = {"truoc": {}, "sau": {}}
    for key, tags in (("truoc", BEFORE), ("sau", AFTER)):
        for family, tag in tags.items():
            for r in read(f"B_{family}_{tag}.csv"):
                results[key][r["ma_ca"]] = r
    # Sáu kịch bản không gắn với ca của mục B: lan1 đo trước khi sửa, lan2 đo sau khi sửa.
    extras = {}
    for key, tag in (("truoc", "lan1"), ("sau", "lan2")):
        extras[key] = {}
        path = RAW / f"C_kich_ban_bo_sung_{tag}.jsonl"
        for line_ in path.read_text("utf-8").splitlines():
            record = json.loads(line_)
            extras[key][record["ma_ca"]] = record["summary"]

    def done(row, key) -> bool | None:
        how = row["cach_do"]
        if how.startswith("ca "):
            r = results[key][how[3:]]
            want = row["hoan_thanh_khi"]
            raw = r["ket_luan_goc"]
            if "confirmed_output" in want:
                return raw.startswith("confirmed_output")
            if "confirmed_time_based" in want:
                return raw.startswith("confirmed_time_based")
            if want.startswith("không có kết luận"):
                return r["nhan_ui"] != "Confirmed"
            if "not confirmed" in want:
                return r["nhan_ui"] == "Not confirmed"
            return r["nhan_ui"] == "Confirmed"
        extra = extras[key]
        if row["ma_kich_ban"] == "C-CMD-cancel":
            s = extra[row["ma_kich_ban"]]
            return s["trang_thai_cuoi"] == "CANCELLED" and s["so_request_cuoi"] < 9
        if row["ma_kich_ban"] in extra:
            s = extra[row["ma_kich_ban"]]
            return (s["http"] != 200 and s["ma_loi"] == s["ma_loi_mong_doi"]
                    and s["request_lab_nhan_them"] == 0)
        return None  # không có tuyến lab

    out = ["| Họ | Kịch bản | Hoàn thành ở lần đo đầu | Hoàn thành sau sửa | Kịch bản chưa hoàn thành "
           "ở lần đo đầu |", "|---|---:|---:|---:|---|"]
    detail = []
    for family in ("os_command_injection", "xxe", "jwt_oauth"):
        rows = [r for r in plan if r["ho"] == family]
        first = [done(r, "truoc") for r in rows]
        second = [done(r, "sau") for r in rows]
        missing = [r["ma_kich_ban"] for r, ok in zip(rows, first) if not ok]
        out.append(f"| {NAMES[family]} | {len(rows)} | {sum(bool(x) for x in first)}/{len(rows)} | "
                   f"{sum(bool(x) for x in second)}/{len(rows)} | {', '.join(missing) or 'không có'} |")
        for r, a, b in zip(rows, first, second):
            mark = lambda v: "không đo được" if v is None else ("có" if v else "không")  # noqa: E731
            detail.append(f"| {r['ma_kich_ban']} | {r['mo_ta']} | {r['hoan_thanh_khi']} | "
                          f"{mark(a)} | {mark(b)} |")
    out += ["", "| Kịch bản | Mô tả | Hoàn thành khi | Lần đo đầu | Sau sửa |", "|---|---|---|---|---|"]
    return out + detail


def zap() -> list[str]:
    """Lượt chính, với ca gặp lỗi công cụ được thay bằng lượt quét lại riêng (F_zap_lan3)."""
    rows = read("F_zap.csv")
    again = {r["ma_ca"]: r for r in read("F_zap_lan3.csv")}
    rescanned = [r["ma_ca"] for r in rows if r["loi"]]
    assert set(rescanned) == set(again), (rescanned, list(again))
    rows = [again[r["ma_ca"]] if r["loi"] else r for r in rows]
    out = ["| Họ | Ca dương | ZAP phát hiện | Ca âm | ZAP báo nhầm | Request trung bình của ZAP "
           "mỗi ca | Hệ thống xác nhận ở lần đo đầu | Hệ thống xác nhận sau sửa | Request trung bình "
           "của hệ thống mỗi ca (lần đo đầu) |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    tp = fp = b_tp = a_tp = 0
    for family in NAMES:
        part = [r for r in rows if r["ho"] == family]
        assert not any(r["loi"] for r in part)
        pos = [r for r in part if r["nhan"] == "duong"]
        neg = [r for r in part if r["nhan"] == "am"]
        hit_pos = sum(r["zap_phat_hien"] == "1" for r in pos)
        hit_neg = sum(r["zap_phat_hien"] == "1" for r in neg)
        sent = [int(r["so_request_zap"]) for r in part]
        first = read(f"B_{family}_{BEFORE[family]}.csv")
        ours = [int(r["so_request"]) for r in first if r["so_request"].isdigit()]
        b = count(first)
        a = count(read(f"B_{family}_{AFTER[family]}.csv"))
        tp, fp, b_tp, a_tp = tp + hit_pos, fp + hit_neg, b_tp + b["tp"], a_tp + a["tp"]
        out.append(f"| {NAMES[family]} | {len(pos)} | {hit_pos} | {len(neg)} | {hit_neg} | "
                   f"{num(sum(sent) / len(sent), 1)} | {b['tp']}/{len(pos)} | {a['tp']}/{len(pos)} | "
                   f"{num(sum(ours) / len(ours), 1)} |")
    out.append(f"| Tổng | 57 | {tp} | 58 | {fp} | | {b_tp}/57 | {a_tp}/57 | |")
    out += ["", "Ca quét lại riêng vì lỗi công cụ ở lượt chính: " + ", ".join(rescanned) + "."]
    out += ["", "| Ca dương | ZAP | Alert khớp | Hệ thống, lần đo đầu | Hệ thống, sau sửa |",
            "|---|---|---|---|---|"]
    first, second = {}, {}
    for family in NAMES:
        first.update({r["ma_ca"]: r for r in read(f"B_{family}_{BEFORE[family]}.csv")})
        second.update({r["ma_ca"]: r for r in read(f"B_{family}_{AFTER[family]}.csv")})
    for r in rows:
        if r["nhan"] == "duong":
            mark = lambda v: "có" if v else "không"  # noqa: E731
            out.append(f"| {r['ma_ca']} | {mark(r['zap_phat_hien'] == '1')} | {r['alert_khop'] or '--'} | "
                       f"{mark(first[r['ma_ca']]['duong_chat'] == '1')} | "
                       f"{mark(second[r['ma_ca']]['duong_chat'] == '1')} |")
    return out


BROKEN = [("xss", "lan1"), ("context_access_control", "lan1"), ("authorization_logic", "lan1"),
          ("authorization_logic", "lan2"), ("authentication_logic", "lan1"),
          ("jwt_oauth", "sau1"), ("os_command_injection", "sau1")]


def broken() -> list[str]:
    out = ["| Họ | Tag | Ca đã chạy | TP | FN | FP | TN | Mã lỗi trong lượt |",
           "|---|---|---:|---:|---:|---:|---:|---|"]
    for family, tag in BROKEN:
        rows = read(f"B_{family}_{tag}.csv")
        c = count(rows)
        errors = defaultdict(int)
        for r in rows:
            if r["loi"]:
                errors[r["loi"].split(":")[0][:40]] += 1
        text = ", ".join(f"{k} ×{v}" for k, v in sorted(errors.items())) or "không có"
        out.append(f"| {NAMES[family]} | {tag} | {len(rows)} | {c['tp']} | {c['fn']} | {c['fp']} | "
                   f"{c['tn']} | {text} |")
    return out


def retrieval() -> list[str]:
    out = ["| Bộ truy xuất | Phạm vi | Truy vấn có nhãn | Truy vấn âm | Hit@1 | Hit@3 | Hit@5 | MRR |",
           "|---|---|---:|---:|---:|---:|---:|---:|"]
    for backend in ("hybrid", "bm25", "dense"):
        data = json.loads((RAW / f"D_retrieval_{backend}.json").read_text("utf-8"))
        scopes = [("cả kho", data["rankings"])] if backend != "hybrid" else [("cả kho", data["rankings"])] + [
            (family, [q for q in data["rankings"] if q["family"] == family])
            for family in ("mfa", "password_reset", "vertical_access_control")]
        for scope, items in scopes:
            ranks = [next((i + 1 for i, c in enumerate(q["ranked"]) if c in q["expected"]), None)
                     for q in items]
            n = len(ranks)
            hit = lambda k: sum(1 for r in ranks if r and r <= k) / n  # noqa: E731
            mrr = sum(1 / r if r else 0 for r in ranks) / n
            negatives = sum(1 for q in items if not q["expected"])
            out.append(f"| {backend} | {scope} | {n} | {negatives} | {num(hit(1))} | {num(hit(3))} | "
                       f"{num(hit(5))} | {num(mrr)} |")
    return out


def round3() -> list[str]:
    data = json.loads((RAW / "E_vong3_lan1.json").read_text("utf-8"))
    out = list(data["table"])
    out += ["", "| Ca | Họ | Nhãn | Weakness mong đợi | Weakness hệ thống báo | Đúng |",
            "|---|---|---|---|---|---|"]
    for case in data["cases"]:
        out.append(f"| {case['case_id']} | {case['family']} | {case['label']} | "
                   f"{'; '.join(case['expected']) or '--'} | {'; '.join(case['predicted']) or '--'} | "
                   f"{'có' if case['dung'] else 'không'} |")
    return out


def zap_sql() -> list[str]:
    """Mục F2: bốn tuyến SQL của lab 9009, hệ thống và ZAP."""
    ours = {r["ma_ca"]: r for r in read("F2_sql_injection_lan1.csv")}
    theirs = {r["ma_ca"]: r for r in read("F_zap_F2_lan1.csv")}
    assert set(ours) == set(theirs) and not any(r["loi"] for r in theirs.values())
    out = ["| Ca | Tuyến | Nhãn | Nhãn giao diện của hệ thống | Request của hệ thống | ZAP phát hiện | "
           "Alert khớp | Request của ZAP |", "|---|---|---|---|---:|---|---|---:|"]
    for key, r in ours.items():
        z = theirs[key]
        out.append(f"| {key} | :{r['cong']}{r['tuyen']} | {r['nhan']} | {r['nhan_ui']} | {r['so_request']} | "
                   f"{'có' if z['zap_phat_hien'] == '1' else 'không'} | {z['alert_khop'] or '--'} | "
                   f"{z['so_request_zap']} |")
    c = count(list(ours.values()))
    z_tp = sum(1 for k, z in theirs.items() if z["nhan"] == "duong" and z["zap_phat_hien"] == "1")
    z_fp = sum(1 for k, z in theirs.items() if z["nhan"] == "am" and z["zap_phat_hien"] == "1")
    out += ["", f"Hệ thống: TP {c['tp']}, FN {c['fn']}, FP {c['fp']}, TN {c['tn']}. "
                f"ZAP: {z_tp} trên {c['tp'] + c['fn']} tuyến có lỗi, {z_fp} trên {c['fp'] + c['tn']} tuyến đã vá."]
    return out


def sections() -> dict[str, list[str]]:
    return {
        "B1": table_b(BEFORE, "duong_chat"), "B2": table_b(AFTER, "duong_chat"),
        "B3": table_b(BEFORE, "duong_long"), "B4": table_b(AFTER, "duong_long"),
        "B5": labels(BEFORE), "B6": labels(AFTER), "B7": wrong(BEFORE), "B8": wrong(AFTER),
        "B9": timing(BEFORE), "B10": timing(AFTER), "B11": broken(),
        "C": scenarios(), "D": retrieval(), "E": round3(), "F": zap(), "F2": zap_sql(),
    }


def main() -> None:
    """Không tham số: in mọi bảng. Hai tham số <mẫu> <đích>: thay các dòng <!--BANG:khóa-->."""
    parts = sections()
    if len(sys.argv) == 3:
        text = Path(sys.argv[1]).read_text("utf-8")
        for key, lines in parts.items():
            marker = f"<!--BANG:{key}-->"
            assert text.count(marker) == 1, (key, text.count(marker))
            text = text.replace(marker, "\n".join(lines))
        assert "<!--BANG:" not in text
        Path(sys.argv[2]).write_text(text, encoding="utf-8")
        return
    for key, lines in parts.items():
        print(f"\n### {key}\n")
        print("\n".join(lines))


if __name__ == "__main__":
    main()

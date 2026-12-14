"""Sinh ket_qua.md từ các tệp trong raw/. Mọi bảng số được tính lại mỗi lần chạy.

    python viet_ket_qua.py > ../ket_qua.md
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cham_passive  # noqa: E402
import cham_probe  # noqa: E402

ROOT = HERE.parent
RAW = ROOT / "raw"
PROBE_FAMILIES = ("sql_injection", "nosql_injection")
PASSIVE_FAMILIES = ("mfa", "password_reset", "vertical_access_control")
NAMES = {**cham_probe.FAMILY_NAMES, **cham_passive.FAMILY_NAMES}


def comma(value: float) -> str:
    return f"{value:.3f}".replace(".", ",")


def probe_totals(tag: str) -> dict[str, dict[str, int]]:
    totals: dict[str, dict[str, int]] = {}
    for row in cham_probe.score(tag)["rows"]:
        total = totals.setdefault(
            row["family"], dict.fromkeys(("labs", "passed", "tp", "fn", "fp", "tn"), 0)
        )
        total["labs"] += 1
        total["passed"] += row["tp"] > 0
        for key in ("tp", "fn", "fp", "tn"):
            total[key] += row[key]
    return totals


def passive_totals(tag: str) -> dict[str, dict[str, int]]:
    totals: dict[str, dict[str, int]] = {}
    for row in cham_passive.score(tag)["rows"]:
        total = totals.setdefault(
            row["family"], dict.fromkeys(("labs", "passed", "tp", "fn", "fp", "tn"), 0)
        )
        total["labs"] += 1
        total["passed"] += row["tp"] > 0
        for key in ("tp", "fn", "fp", "tn"):
            total[key] += row[key]
    return totals


def coverage_table() -> str:
    before = {**probe_totals("truoc_mac_dinh"), **passive_totals("truoc")}
    after = {**probe_totals("sau_mac_dinh"), **passive_totals("sau")}
    lines = [
        "| Họ | Cách đo | Số bài | Đạt, trước khi sửa | Đạt, sau khi sửa |",
        "|---|---|---:|---:|---:|",
    ]
    labs = done_before = done_after = 0
    for family in (*PROBE_FAMILIES, *PASSIVE_FAMILIES):
        how = (
            "phép thử chủ động từ request sạch, lựa chọn mặc định"
            if family in PROBE_FAMILIES
            else "luật trên giao dịch của người kiểm thử và phân tích chuỗi"
        )
        lines.append(
            f"| {NAMES[family]} | {how} | {after[family]['labs']} | "
            f"{before[family]['passed']} | {after[family]['passed']} |"
        )
        labs += after[family]["labs"]
        done_before += before[family]["passed"]
        done_after += after[family]["passed"]
    lines.append(f"| Cả năm họ | | {labs} | {done_before} | {done_after} |")
    lines.append(
        f"| Tỉ lệ | | | {done_before}/{labs} = {comma(done_before / labs)} | "
        f"{done_after}/{labs} = {comma(done_after / labs)} |"
    )
    return "\n".join(lines)


def case_table(pairs: list[tuple[str, dict, dict]]) -> str:
    lines = [
        "| Họ | Lượt | Ca dương | TP | FN | Ca âm | FP | TPR | FPR | Youden |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for family in pairs[0][1]:
        for label, totals, _ in pairs:
            total = totals[family]
            pos, neg = total["tp"] + total["fn"], total["fp"] + total["tn"]
            lines.append(
                f"| {NAMES[family]} | {label} | {pos} | {total['tp']} | {total['fn']} | "
                f"{neg} | {total['fp']} | {comma(total['tp'] / pos)} | "
                f"{comma(total['fp'] / neg)} | "
                f"{comma(total['tp'] / pos - total['fp'] / neg)} |"
            )
    return "\n".join(lines)


def cross_family(tag: str) -> str:
    cross = cham_probe.score(tag)["cross"]
    fp = sum(row["fp"] for row in cross)
    cases = fp + sum(row["tn"] for row in cross)
    unconfirmed = sum(row["unconfirmed"] for row in cross)
    return f"{cases} ca, {fp} ca bị báo Confirmed, {unconfirmed} ca có Finding chưa xác nhận"


def retrieval_table() -> str:
    lines = [
        "| Phép đo | Số ca | Bộ truy xuất | Hit@1 | Hit@3 | Hit@5 | MRR |",
        "|---|---:|---|---:|---:|---:|---:|",
    ]
    for key, label in (
        ("metrics", "Truy vấn có nhãn (tên weakness và câu hỏi của người kiểm thử)"),
        ("case_metrics", "Ca có nhãn (truy vấn do bộ phân tích dựng lúc chạy)"),
    ):
        for backend in ("bm25", "dense", "hybrid"):
            report = json.loads((RAW / f"truy_xuat_{backend}.json").read_text("utf-8"))
            m = report[key]["all"]
            lines.append(
                f"| {label} | {m['queries']} | {backend} | {comma(m['hit_at_1'])} | "
                f"{comma(m['hit_at_3'])} | {comma(m['hit_at_5'])} | {comma(m['mrr'])} |"
            )
    report = json.loads((RAW / "truy_xuat_bm25.json").read_text("utf-8"))
    gate = report["gate"]
    kept = sum(not row["retrieved"] for row in gate)
    lines.append(
        f"| Giao dịch ngoài phạm vi (đạt khi không truy xuất) | {len(gate)} | – | "
        f"{kept}/{len(gate)} đạt | | | |"
    )
    return "\n".join(lines)


def retrieval_by_family() -> str:
    lines = [
        "| Họ | Số ghi chú | Số đoạn | Truy vấn có nhãn | Hit@1 | Hit@5 | Ca có nhãn | "
        "Hit@1 | Hit@5 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    report = json.loads((RAW / "truy_xuat_hybrid.json").read_text("utf-8"))
    corpus = ROOT.parents[2] / "backend" / "app" / "rag" / "corpus"
    for family in (*PROBE_FAMILIES, *PASSIVE_FAMILIES):
        notes = len(list((corpus / family).glob("*.md")))
        q, c = report["metrics"][family], report["case_metrics"][family]
        lines.append(
            f"| {NAMES[family]} | {notes} | {notes * 3} | {q['queries']} | "
            f"{comma(q['hit_at_1'])} | {comma(q['hit_at_5'])} | {c['queries']} | "
            f"{comma(c['hit_at_1'])} | {comma(c['hit_at_5'])} |"
        )
    return "\n".join(lines)


def main() -> None:
    template = (HERE / "ket_qua.mau.md").read_text(encoding="utf-8")
    default_before, default_after = probe_totals("truoc_mac_dinh"), probe_totals(
        "sau_mac_dinh"
    )
    each_before, each_after = probe_totals("truoc_moi_dau_vao"), probe_totals(
        "sau_moi_dau_vao"
    )
    parts = {
        "MA_NGUON": (RAW / "ma_nguon_sau.sha256").read_text().strip(),
        "DO_PHU": coverage_table(),
        "PROBE_MAC_DINH": case_table(
            [("trước", default_before, None), ("sau", default_after, None)]
        ),
        "PROBE_MOI_DAU_VAO": case_table(
            [("trước", each_before, None), ("sau", each_after, None)]
        ),
        "CHEO_TRUOC": cross_family("truoc_mac_dinh"),
        "CHEO_SAU": cross_family("sau_mac_dinh"),
        "PROBE_TUNG_BAI_TRUOC": cham_probe.render(cham_probe.score("truoc_mac_dinh")),
        "PROBE_TUNG_BAI_SAU": cham_probe.render(cham_probe.score("sau_mac_dinh")),
        "PROBE_TUNG_BAI_MOI_DAU_VAO_SAU": cham_probe.render(
            cham_probe.score("sau_moi_dau_vao")
        ),
        "PASSIVE": case_table(
            [
                ("trước", passive_totals("truoc"), None),
                ("sau", passive_totals("sau"), None),
            ]
        ),
        "PASSIVE_TUNG_BAI_TRUOC": cham_passive.render(cham_passive.score("truoc")),
        "PASSIVE_TUNG_BAI_SAU": cham_passive.render(cham_passive.score("sau")),
        "TRUY_XUAT": retrieval_table(),
        "TRUY_XUAT_THEO_HO": retrieval_by_family(),
        "PYTEST": (RAW / "pytest.txt").read_text().strip().splitlines()[-1],
        "MAVEN": (RAW / "maven.txt").read_text().strip().splitlines()[-1],
    }
    for key, value in parts.items():
        marker = "{{" + key + "}}"
        if marker not in template:
            raise SystemExit(f"mẫu thiếu {marker}")
        template = template.replace(marker, value)
    if "{{" in template:
        raise SystemExit("mẫu còn chỗ chưa điền")
    print(template, end="")


if __name__ == "__main__":
    main()

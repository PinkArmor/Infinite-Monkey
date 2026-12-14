"""Đo bộ ca vòng ba (mã R3-*) ở mode rule, đếm theo test case như measure.py của vòng hai.

    .venv/bin/python docs/do-luong/2026-12-07/scripts/e_vong3_do.py <tag> [tiền tố mã ca]

Ghi raw/E_vong3_<tag>.json và in bảng Markdown. Với tiền tố R2- thì đo lại 20 ca của vòng
hai trên mã hiện tại và ghi raw/E_vong2_<tag>.json; bộ đó đã dùng để sửa luật nên là in-sample.
"""

import json
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[2]
sys.path.insert(0, str(REPO / "backend"))

from app.evaluation.cases import load_cases  # noqa: E402
from app.evaluation.metrics import run_case  # noqa: E402
from app.infrastructure.analyzers.registry import build_family_analyzers  # noqa: E402

NAMES = {"sql_injection": "SQL Injection", "nosql_injection": "NoSQL Injection",
         "mfa": "MFA/2FA", "password_reset": "Account Recovery/Password Reset",
         "vertical_access_control": "Vertical Access Control"}


def num(value) -> str:
    return "--" if value is None else f"{value:.3f}".replace(".", ",")


def line(name, c) -> str:
    tpr = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None
    fpr = c["fp"] / (c["fp"] + c["tn"]) if c["fp"] + c["tn"] else None
    youden = None if tpr is None or fpr is None else tpr - fpr
    return (f"| {name} | {sum(c.values())} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | "
            f"{num(tpr)} | {num(fpr)} | {num(youden)} | ngoài mẫu |")


def main() -> None:
    tag = sys.argv[1]
    prefix = sys.argv[2] if len(sys.argv) > 2 else "R3-"
    sample = "ngoài mẫu" if prefix == "R3-" else "in-sample"
    out = ROOT / "raw" / f"E_vong{prefix[1]}_{tag}.json"
    if out.exists():
        raise SystemExit(f"{out.name} đã có; không ghi đè một lượt đã đo")
    cases = [c for c in load_cases() if c.id.startswith(prefix)]
    analyzers = build_family_analyzers()
    counts = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    rows = []
    for case in cases:
        started = time.perf_counter()
        result = run_case(case, analyzers[case.family])
        declared = bool(case.expected)
        hit = bool(set(case.expected) & set(result.predicted))
        anything = bool(result.predicted)
        bucket = counts[case.family]
        if declared:
            bucket["tp" if hit else "fn"] += 1
        else:
            bucket["fp" if anything else "tn"] += 1
        rows.append({"case_id": case.id, "family": case.family, "label": case.label,
                     "expected": case.expected, "predicted": sorted(result.predicted),
                     "dung": hit if declared else not anything,
                     "ms": round((time.perf_counter() - started) * 1000, 2),
                     "error": result.error, "diagnostics": list(result.diagnostics)})
        print(f"  {'ok  ' if rows[-1]['dung'] else 'LỆCH'} {case.id:<14} {case.label:<10} "
              f"pred={sorted(result.predicted)}")
    lines = ["| Họ | Ca | TP | FN | FP | TN | TPR | FPR | Youden | Mẫu |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
    total = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    for family, name in NAMES.items():
        if family in counts:
            lines.append(line(name, counts[family]).replace("ngoài mẫu", sample))
            for key in total:
                total[key] += counts[family][key]
    lines.append(line(f"Tổng {len(counts)} họ có ca", total).replace("ngoài mẫu", sample))
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    out.write_text(json.dumps({"tag": tag, "mode": "rule", "commit": commit, "cases": rows,
                               "counts": dict(counts), "table": lines},
                              indent=1, ensure_ascii=False), "utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

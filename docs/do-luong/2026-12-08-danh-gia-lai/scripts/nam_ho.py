"""Phần B và G: chạy bộ ca của năm họ phân tích bằng luật theo danh sách mã ca đã chốt.

    .venv/bin/python docs/do-luong/2026-12-08-danh-gia-lai/scripts/nam_ho.py \
        --bo 57 --cau-hinh rules --tag B1_rules_luot1 [--backend <thư mục backend khác>]

`--bo 57` đọc cases/B1_57_ca.csv, `--bo 20` đọc cases/B2_20_ca.csv. Script tự đọc tệp ca theo
đường dẫn trong danh sách (không dùng `load_cases`), kiểm SHA-256 của từng tệp với bản chốt,
rồi gọi analyzer của họ qua `build_family_analyzers` của cây mã được chỉ định. Nhờ vậy cùng
một script chạy được trên commit cũ (`--backend <worktree>/backend`) với đúng tệp ca hiện tại.

Cấu hình:
  rules             chỉ luật (không có LLMClient)
  model_rules       luật + tầng duyệt lại bằng mô hình (ollama_findings_client, như FAMILY_REVIEW=llm)
  model_rules_rag   như trên + kho tri thức đi kèm (knowledge_base_retrievers, như FAMILY_REVIEW=rag)

Script KHÔNG đọc nhãn khi gọi analyzer. Nhãn chỉ được ghép vào dòng kết quả sau khi analyzer
trả về. Kết quả từng ca ghi ra raw/<tag>.jsonl; script từ chối ghi đè tag đã có.
"""

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parents[2]
TZ = timezone(timedelta(hours=7))
LISTS = {"57": "B1_57_ca.csv", "20": "B2_20_ca.csv"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bo", choices=sorted(LISTS), required=True)
    parser.add_argument("--cau-hinh", choices=("rules", "model_rules", "model_rules_rag"),
                        default="rules")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--backend", type=Path, default=REPO / "backend",
                        help="thư mục backend của cây mã cần đo (mặc định: cây hiện tại)")
    args = parser.parse_args()

    out = ROOT / "raw" / f"{args.tag}.jsonl"
    if out.exists():
        parser.error(f"{out} đã có; chọn tag khác")
    backend = args.backend.resolve()
    sys.path.insert(0, str(backend))
    os.chdir(backend)

    from app.domain.models.http_transaction import HttpTransaction
    from app.infrastructure.analyzers.composite_analyzer import is_diagnostic
    from app.infrastructure.analyzers.registry import build_family_analyzers

    with (ROOT / "cases" / LISTS[args.bo]).open(encoding="utf-8", newline="") as handle:
        listed = list(csv.DictReader(handle))
    cases = []
    for row in listed:
        raw = (REPO / row["tep"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise SystemExit(f"{row['tep']}: SHA-256 khác bản chốt")
        cases.append(json.loads(raw))

    retrieved: list[int] = []
    llm_calls = [0]
    rule_analyzers = build_family_analyzers()
    if args.cau_hinh == "rules":
        analyzers = rule_analyzers
    else:
        from app.domain.interfaces.llm_client import LLMClient
        from app.domain.interfaces.retriever import Retriever
        from app.infrastructure.llm.family_review import ollama_findings_client

        inner_client = ollama_findings_client()

        class Counting(LLMClient):
            def generate(self, prompt: str) -> str:
                llm_calls[0] += 1
                return inner_client.generate(prompt)

        source = None
        if args.cau_hinh == "model_rules_rag":
            from app.rag.bm25 import knowledge_base_retrievers

            factory = knowledge_base_retrievers()

            class CountingRetriever(Retriever):
                def __init__(self, inner):
                    self.inner = inner

                def retrieve(self, query: str, top_k: int = 5) -> list[str]:
                    chunks = self.inner.retrieve(query, top_k)
                    retrieved.append(len(chunks))
                    return chunks

            def source(family):
                return CountingRetriever(factory(family))

        analyzers = build_family_analyzers(llm_client=Counting(), retriever=source)

    commit = subprocess.run(["git", "-C", str(backend), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    meta = {"meta": True, "tag": args.tag, "bo": args.bo, "cau_hinh": args.cau_hinh,
            "backend": str(backend), "commit": commit,
            "started_at": datetime.now(TZ).isoformat(timespec="seconds"),
            "env": {k: os.getenv(k) for k in ("LLM_MODEL", "LLM_TIMEOUT_SECONDS",
                                               "RAG_RETRIEVER", "LLM_BASE_URL")}}
    lines = [meta]
    for data in cases:
        transaction = HttpTransaction.model_validate(data["transaction"])
        family = data["family"]
        # Kết quả của luật trên chính ca này, để đếm Finding bị xóa hoặc được thêm.
        rule_only = sorted({f.weakness for f in rule_analyzers[family].analyze(transaction)
                            if not is_diagnostic(f)})
        calls_before, docs_before = llm_calls[0], len(retrieved)
        predicted, diagnostics, error = [], [], None
        started = time.perf_counter()
        try:
            for finding in analyzers[family].analyze(transaction):
                (diagnostics if is_diagnostic(finding) else predicted).append(finding.weakness)
        except Exception as exc:  # ghi theo ca, không dừng cả lượt
            error = f"{type(exc).__name__}: {exc}"[:300]
        duration_ms = (time.perf_counter() - started) * 1000
        lines.append({
            "ma_ca": data["id"], "ho": family, "nhan": data["label"],
            "expected": sorted(data["expected"]), "predicted": sorted(set(predicted)),
            "rule_only": rule_only, "diagnostics": diagnostics, "error": error,
            "duration_ms": round(duration_ms, 3),
            "llm_calls": llm_calls[0] - calls_before,
            "so_tai_lieu": retrieved[docs_before:],
        })
        mark = "LOI" if error else "ok"
        print(f"{mark} {data['id']:12} {duration_ms:10.2f} ms pred={sorted(set(predicted))} "
              f"diag={len(diagnostics)}", flush=True)
    meta["finished_at"] = datetime.now(TZ).isoformat(timespec="seconds")
    with out.open("x", encoding="utf-8") as handle:
        for line in lines:
            handle.write(json.dumps(line, ensure_ascii=False) + "\n")
    print(f"đã ghi {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

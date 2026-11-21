"""Audit research metadata. Does not rebuild or read the FAISS index.

From backend:
..\\.venv\\Scripts\\python.exe -m scripts.audit_research_sources
"""

from __future__ import annotations

import json
from pathlib import Path

from app.rag.source_audit import audit_tree

_ROOT = Path(__file__).resolve().parents[1] / "data" / "research"
_REPORT = _ROOT / "audit.json"


def main() -> None:
    report = audit_tree(_ROOT)
    _REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    for area, body in report.items():
        qualities: dict[str, int] = {}
        for source in body["sources"]:
            quality = source.get("quality", "missing")
            qualities[quality] = qualities.get(quality, 0) + 1
        print(
            area,
            "sources",
            len(body["sources"]),
            "untracked",
            len(body["untracked_raw"]),
            qualities,
        )
    print(f"wrote {_REPORT}")


if __name__ == "__main__":
    main()

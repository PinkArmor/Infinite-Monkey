"""Mark research sources. This module does not read or write FAISS."""

from __future__ import annotations

import json
from pathlib import Path

_UNVERIFIED = ("notes in my own words", "reconstructed")
_WEAK_BYTES = 80_000


def audit_tree(root: Path) -> dict:
    areas = {}
    for area in ("authentication", "authorization"):
        base = root / area
        records = _records(base / "sources.jsonl")
        raw_root = base / "raw"
        known = {item.get("raw_file") for item in records}
        untracked = []
        if raw_root.is_dir():
            for path in sorted(raw_root.rglob("*")):
                if not path.is_file() or path.name == ".gitkeep":
                    continue
                relative = path.relative_to(base).as_posix()
                if relative not in known:
                    untracked.append(relative)
        marked = [_mark(base, item) for item in records]
        areas[area] = {"sources": marked, "untracked_raw": untracked}
    return areas


def _records(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _mark(base: Path, record: dict) -> dict:
    marked = dict(record)
    raw_name = record.get("raw_file") or ""
    raw = base / raw_name if raw_name else None
    extracted_name = record.get("extracted_file") or ""
    extracted = base / extracted_name if extracted_name else None
    if raw is None or not raw.is_file():
        marked["quality"] = "missing"
        return marked
    text = raw.read_text(encoding="utf-8", errors="replace").lower()
    if any(marker in text for marker in _UNVERIFIED):
        marked["quality"] = "unverifiable"
    elif raw.stat().st_size >= _WEAK_BYTES and (
        extracted is None or not extracted.is_file()
    ):
        marked["quality"] = "weak"
    elif extracted is not None and extracted.is_file():
        marked["quality"] = "usable"
    else:
        marked["quality"] = "raw_only"
    return marked

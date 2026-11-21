import json
from pathlib import Path

from app.rag.source_audit import audit_tree


def test_audit_marks_paraphrase_and_does_not_create_an_index(tmp_path: Path):
    area = tmp_path / "authentication"
    raw = area / "raw" / "medium"
    extracted = area / "extracted" / "other"
    raw.mkdir(parents=True)
    extracted.mkdir(parents=True)
    (raw / "paraphrase.md").write_text(
        "Notes in my own words. The JSON below is reconstructed.\n",
        encoding="utf-8",
    )
    (raw / "guide.md").write_text(
        "A form parser binds a missing field.\n", encoding="utf-8"
    )
    (extracted / "guide.md").write_text("Missing field.\n", encoding="utf-8")
    (raw / "loose.md").write_text("no metadata\n", encoding="utf-8")
    records = [
        {
            "source_id": "SRC-1",
            "raw_file": "raw/medium/paraphrase.md",
            "extracted_file": "",
        },
        {
            "source_id": "SRC-2",
            "raw_file": "raw/medium/guide.md",
            "extracted_file": "extracted/other/guide.md",
        },
    ]
    (area / "sources.jsonl").write_text(
        "\n".join(json.dumps(item) for item in records) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "authorization").mkdir()
    report = audit_tree(tmp_path)
    qualities = {
        item["source_id"]: item["quality"]
        for item in report["authentication"]["sources"]
    }
    assert qualities == {"SRC-1": "unverifiable", "SRC-2": "usable"}
    assert report["authentication"]["untracked_raw"] == ["raw/medium/loose.md"]
    assert report["authorization"]["sources"] == []
    assert not list(tmp_path.rglob("*.faiss"))

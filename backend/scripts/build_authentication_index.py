"""Build the Authentication FAISS index from the logic notes."""

from app.rag.logic_index import LogicIndex
from app.rag.logic_notes import INDEX_DIR, load_logic_notes


def main() -> None:
    notes = load_logic_notes()
    LogicIndex.build(notes).save(INDEX_DIR)
    print(f"Wrote {len(notes)} notes to {INDEX_DIR}")


if __name__ == "__main__":
    main()

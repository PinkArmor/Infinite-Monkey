"""Build the Context-Dependent Access Control FAISS index from the logic notes."""

from app.rag.logic_index import LogicIndex
from app.rag.logic_notes import context_access_control_corpus, load_logic_notes


def main() -> None:
    corpus = context_access_control_corpus()
    notes = load_logic_notes(corpus.notes_dir)
    LogicIndex.build(notes).save(
        corpus.index_dir,
        index_filename=corpus.index_filename,
        corpus_name=corpus.name,
    )
    print(f"Wrote {len(notes)} notes to {corpus.index_dir}")


if __name__ == "__main__":
    main()
